package com.blomict.vindex.tiles;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.MerkleTree;
import com.blomict.vindex.merkle.ProofVerifier;
import com.blomict.vindex.merkle.Rfc6962;
import com.blomict.vindex.merkle.Verification;
import com.blomict.vindex.merkle.Verification.Reason;
import com.blomict.vindex.note.Checkpoint;
import com.blomict.vindex.tiles.TestLogs.MapReader;
import java.io.FileNotFoundException;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Random;
import java.util.Set;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class TiledTreeTest {

  /** The c2sp.org/tlog-tiles example size. */
  private static final long SPEC_SIZE = 70000;

  private static Map<String, byte[]> specTiles;
  private static Hash specRoot;
  private static MerkleTree specTree;

  @BeforeAll
  static void buildSpecExample() {
    specTiles = TestLogs.tiles(SPEC_SIZE);
    specTree = MerkleTree.of(TestLogs.leafHashes(SPEC_SIZE));
    specRoot = specTree.root();
  }

  @Test
  void testTilesMatchGoByteForByte() throws Exception {
    Map<String, String> go = new HashMap<>();
    String goRoot = null;
    for (String line : TestLogs.resourceLines("go-tile-vectors.txt")) {
      String[] f = line.split(" ", -1);
      if (f[0].equals("tile")) {
        go.put(f[1], f[2]);
      } else if (f[0].equals("root")) {
        assertEquals(Long.toString(SPEC_SIZE), f[1]);
        goRoot = f[2];
      }
    }
    assertEquals(Base64.getEncoder().encodeToString(specRoot.toBytes()), goRoot);
    // 273 full and 1 partial level 0 tiles, 1 full and 1 partial level 1 tiles, 1 partial level
    // 2 tile, and 274 entry bundles.
    assertEquals(551, go.size());
    Map<String, String> java = new HashMap<>();
    for (Map.Entry<String, byte[]> tile : specTiles.entrySet()) {
      java.put(
          tile.getKey(),
          HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(tile.getValue())));
    }
    assertEquals(go, java);
  }

  @Test
  void theSpecExampleRootNeedsExactlyThreePartialTiles() throws Exception {
    MapReader reader = new MapReader(specTiles);
    TiledTree tree = TiledTree.of(TestLogs.checkpoint(SPEC_SIZE), reader);
    assertEquals(specRoot, tree.computeRoot());
    assertEquals(
        Set.of("tile/0/273.p/112", "tile/1/001.p/17", "tile/2/000.p/1"),
        new HashSet<>(reader.reads));
    assertEquals(3, reader.reads.size());
  }

  @Test
  void proofsMatchTheReferenceTreeForEveryIndexAndOldSize() throws Exception {
    for (int size : new int[] {1, 2, 3, 4, 5, 7, 8, 9, 31, 255, 256, 257, 511, 512, 513, 769}) {
      MerkleTree reference = MerkleTree.of(TestLogs.leafHashes(size));
      TiledTree tree = TiledTree.of(TestLogs.checkpoint(size), new MapReader(TestLogs.tiles(size)));
      assertEquals(reference.root(), tree.computeRoot(), "size " + size);
      for (int i = 0; i < size; i++) {
        assertEquals(reference.inclusionProof(i), tree.inclusionProof(i), "size " + size);
      }
      for (int m = 0; m <= size; m++) {
        assertEquals(reference.consistencyProof(m), tree.consistencyProof(m), "size " + size);
      }
    }
  }

  @Test
  void verifiesInclusionAcrossTheSpecExample() throws Exception {
    TiledTree tree = TiledTree.of(TestLogs.checkpoint(SPEC_SIZE), new MapReader(specTiles));
    Random random = new Random(0x7113);
    List<Long> indices = new ArrayList<>(List.of(0L, 255L, 256L, 65535L, 65536L, 69887L, 69999L));
    for (int i = 0; i < 100; i++) {
      indices.add((long) random.nextInt((int) SPEC_SIZE));
    }
    for (long index : indices) {
      assertTrue(tree.verifyInclusion(index, TestLogs.entry(index)).isValid(), "index " + index);
      assertEquals(
          new Verification.Invalid(Reason.ROOT_MISMATCH),
          tree.verifyInclusion(index, TestLogs.entry(index + 1)));
    }
  }

  @Test
  void verifiesConsistencyFromEarlierCheckpoints() throws Exception {
    TiledTree newer = TiledTree.of(TestLogs.checkpoint(SPEC_SIZE), new MapReader(specTiles));
    for (long oldSize :
        new long[] {0, 1, 255, 256, 257, 1000, 65535, 65536, 65537, 69887, 69888, 69999, 70000}) {
      Checkpoint older =
          TestLogs.checkpoint("example.com/log", oldSize, specTree.rootAt((int) oldSize));
      assertTrue(newer.verifyConsistency(older).isValid(), "size " + oldSize);
      // A log keeps the partial tiles of every tree size it published a checkpoint for, until
      // the full tiles replace them.
      Map<String, byte[]> published = new HashMap<>(TestLogs.tiles(oldSize));
      published.putAll(specTiles);
      TiledTree olderTree = TiledTree.of(older, new MapReader(published));
      assertEquals(older.rootHash(), olderTree.computeRoot(), "size " + oldSize);
      if (oldSize > 0) {
        assertTrue(olderTree.verifyInclusion(oldSize - 1, TestLogs.entry(oldSize - 1)).isValid());
      }
    }
  }

  @Test
  void readsFullTilesWhenPartialOnesHaveBeenReplaced() throws Exception {
    // Only the tiles for 70000 entries are served. For these older sizes, every partial tile has
    // been replaced by a full one, which must be read instead.
    for (long oldSize : new long[] {1, 255, 257, 1000, 65535}) {
      Checkpoint older =
          TestLogs.checkpoint("example.com/log", oldSize, specTree.rootAt((int) oldSize));
      MapReader reader = new MapReader(specTiles);
      TiledTree olderTree = TiledTree.of(older, reader);
      assertEquals(older.rootHash(), olderTree.computeRoot(), "size " + oldSize);
      assertTrue(olderTree.verifyInclusion(oldSize - 1, TestLogs.entry(oldSize - 1)).isValid());
      assertTrue(reader.reads.stream().anyMatch(p -> p.contains(".p/")), "size " + oldSize);
    }
  }

  @Test
  void rejectsInconsistentCheckpoints() throws Exception {
    TiledTree tree = TiledTree.of(TestLogs.checkpoint(1000), new MapReader(TestLogs.tiles(1000)));
    Hash forged = Rfc6962.leafHash(new byte[] {1});
    assertEquals(
        new Verification.Invalid(Reason.ROOT_MISMATCH),
        tree.verifyConsistency(TestLogs.checkpoint("example.com/log", 500, forged)));
    assertEquals(
        new Verification.Invalid(Reason.OLD_SIZE_EXCEEDS_NEW_SIZE),
        tree.verifyConsistency(TestLogs.checkpoint(1001)));
    assertEquals(
        new Verification.Invalid(Reason.ROOT_MISMATCH),
        tree.verifyConsistency(TestLogs.checkpoint("example.com/log", 1000, forged)));
    assertTrue(tree.verifyConsistency(TestLogs.checkpoint(1000)).isValid());
    Checkpoint otherLog = TestLogs.checkpoint("example.com/other", 500, forged);
    assertThrows(IllegalArgumentException.class, () -> tree.verifyConsistency(otherLog));
  }

  @Test
  void aForgedHashInAnyTileUsedByAProofMakesItFail() throws Exception {
    Checkpoint checkpoint = TestLogs.checkpoint(SPEC_SIZE);
    long index = 43210;
    MapReader probe = new MapReader(specTiles);
    TiledTree.of(checkpoint, probe).inclusionProof(index);
    assertFalse(probe.reads.isEmpty());
    List<Hash> genuine = specTree.inclusionProof((int) index);
    int forgeriesUsed = 0;
    for (String path : probe.reads) {
      byte[] tile = Objects.requireNonNull(specTiles.get(path));
      for (int hash = 0; hash < tile.length / 32; hash++) {
        Map<String, byte[]> forged = new HashMap<>(specTiles);
        byte[] copy = tile.clone();
        copy[hash * 32] ^= 1;
        forged.put(path, copy);
        TiledTree tree = TiledTree.of(checkpoint, new MapReader(forged));
        Verification inclusion = tree.verifyInclusion(index, TestLogs.entry(index));
        // A forged hash that the proof does not use changes nothing; any it uses is caught.
        List<Hash> proof = tree.inclusionProof(index);
        boolean used = !proof.equals(genuine);
        assertEquals(!used, inclusion.isValid(), path + " hash " + hash);
        if (used) {
          forgeriesUsed++;
        }
      }
    }
    // One forged hash per proof element that comes straight from a tile, and more for elements
    // computed from several tile hashes.
    assertTrue(forgeriesUsed >= genuine.size(), "forgeries used: " + forgeriesUsed);
  }

  @Test
  void readsAndVerifiesEntryBundles() throws Exception {
    TiledTree tree = TiledTree.of(TestLogs.checkpoint(SPEC_SIZE), new MapReader(specTiles));
    for (long bundle : new long[] {0, 1, 255, 256, 272, 273}) {
      List<byte[]> entries = tree.readEntries(bundle);
      assertEquals(bundle == 273 ? 112 : 256, entries.size());
      for (int j = 0; j < entries.size(); j++) {
        assertArrayEquals(TestLogs.entry(bundle * 256 + j), entries.get(j));
      }
    }
    assertThrows(IndexOutOfBoundsException.class, () -> tree.readEntries(274));
    assertThrows(IndexOutOfBoundsException.class, () -> tree.readEntries(-1));
    TiledTree empty = TiledTree.of(TestLogs.checkpoint(0), new MapReader(Map.of()));
    assertThrows(IndexOutOfBoundsException.class, () -> empty.readEntries(0));
    // A log whose size is a multiple of 256 has no partial bundle after its last full one.
    TiledTree full = TiledTree.of(TestLogs.checkpoint(256), new MapReader(TestLogs.tiles(256)));
    assertEquals(256, full.readEntries(0).size());
    assertThrows(IndexOutOfBoundsException.class, () -> full.readEntries(1));
  }

  @Test
  void readsAPartialBundleFromTheFullOneWhenItIsGone() throws Exception {
    // The log has grown to 70300 entries and replaced the partial bundle 273.p/112 with a full
    // bundle. It still serves the partial hash tiles of the 70000 checkpoint.
    Map<String, byte[]> tiles = new HashMap<>(TestLogs.tiles(SPEC_SIZE));
    tiles.putAll(TestLogs.tiles(70300));
    tiles.remove("tile/entries/273.p/112");
    MapReader reader = new MapReader(tiles);
    TiledTree tree = TiledTree.of(TestLogs.checkpoint(SPEC_SIZE), reader);
    List<byte[]> entries = tree.readEntries(273);
    assertEquals(112, entries.size());
    assertArrayEquals(TestLogs.entry(69999), entries.get(111));
    assertEquals(List.of("tile/entries/273.p/112", "tile/entries/273"), reader.reads.subList(0, 2));
  }

  @Test
  void rejectsTamperedOrMalformedBundles() throws Exception {
    Checkpoint checkpoint = TestLogs.checkpoint(1000);
    Map<String, byte[]> tiles = TestLogs.tiles(1000);

    Map<String, byte[]> tampered = new HashMap<>(tiles);
    byte[] bundle = Objects.requireNonNull(tiles.get("tile/entries/001")).clone();
    bundle[bundle.length - 1] ^= 1;
    tampered.put("tile/entries/001", bundle);
    InvalidTileException e =
        assertThrows(
            InvalidTileException.class,
            () -> TiledTree.of(checkpoint, new MapReader(tampered)).readEntries(1));
    assertEquals("entry bundle tile/entries/001 does not match the checkpoint", e.getMessage());

    Map<String, byte[]> short1 = new HashMap<>(tiles);
    short1.put("tile/entries/003.p/232", tiles.get("tile/entries/001"));
    assertThrows(
        InvalidTileException.class,
        () -> TiledTree.of(checkpoint, new MapReader(short1)).readEntries(3));

    Map<String, byte[]> missing = new HashMap<>(tiles);
    missing.remove("tile/entries/001");
    assertThrows(
        FileNotFoundException.class,
        () -> TiledTree.of(checkpoint, new MapReader(missing)).readEntries(1));
  }

  @Test
  void rejectsTilesOfTheWrongLength() throws Exception {
    Checkpoint checkpoint = TestLogs.checkpoint(1000);
    Map<String, byte[]> tiles = TestLogs.tiles(1000);
    for (int delta : new int[] {-32, -1, 1, 32}) {
      Map<String, byte[]> bad = new HashMap<>(tiles);
      bad.put("tile/0/003.p/232", new byte[232 * 32 + delta]);
      InvalidTileException e =
          assertThrows(
              InvalidTileException.class,
              () -> TiledTree.of(checkpoint, new MapReader(bad)).inclusionProof(999));
      assertEquals(
          "tile tile/0/003.p/232 has " + (232 * 32 + delta) + " bytes, expected 7424",
          e.getMessage());
    }
    // The full tile used in place of a missing partial one is checked too.
    TiledTree older =
        TiledTree.of(
            TestLogs.checkpoint(
                "example.com/log", 900, MerkleTree.of(TestLogs.leafHashes(900)).root()),
            new MapReader(Map.of("tile/0/003", new byte[100])));
    InvalidTileException e =
        assertThrows(InvalidTileException.class, () -> older.inclusionProof(899));
    assertEquals("tile tile/0/003 has 100 bytes, expected 8192", e.getMessage());
  }

  @Test
  void aMissingFullTileIsReported() {
    TiledTree tree =
        TiledTree.of(TestLogs.checkpoint(SPEC_SIZE), new MapReader(new HashMap<>(Map.of())));
    assertThrows(FileNotFoundException.class, () -> tree.inclusionProof(0));
  }

  @Test
  void readsEachTileAtMostOncePerCall() throws Exception {
    Checkpoint checkpoint = TestLogs.checkpoint(SPEC_SIZE);
    List<List<String>> calls = new ArrayList<>();
    MapReader a = new MapReader(specTiles);
    TiledTree.of(checkpoint, a).consistencyProof(12345);
    calls.add(a.reads);
    MapReader b = new MapReader(specTiles);
    TiledTree.of(checkpoint, b).readEntries(100);
    calls.add(b.reads);
    MapReader c = new MapReader(specTiles);
    TiledTree.of(checkpoint, c).verifyInclusion(69999, TestLogs.entry(69999));
    calls.add(c.reads);
    for (List<String> reads : calls) {
      assertFalse(reads.isEmpty());
      assertEquals(new HashSet<>(reads).size(), reads.size(), reads.toString());
    }
  }

  @Test
  void checksBoundsAndHandlesEmptyTrees() throws Exception {
    TiledTree tree = TiledTree.of(TestLogs.checkpoint(1000), new MapReader(TestLogs.tiles(1000)));
    assertThrows(IndexOutOfBoundsException.class, () -> tree.inclusionProof(-1));
    assertThrows(IndexOutOfBoundsException.class, () -> tree.inclusionProof(1000));
    assertThrows(IndexOutOfBoundsException.class, () -> tree.consistencyProof(-1));
    assertThrows(IndexOutOfBoundsException.class, () -> tree.consistencyProof(1001));
    assertEquals(List.of(), tree.consistencyProof(0));
    assertEquals(List.of(), tree.consistencyProof(1000));
    for (long index : new long[] {-1, 1000, Long.MAX_VALUE}) {
      assertEquals(
          new Verification.Invalid(Reason.INDEX_OUT_OF_RANGE),
          tree.verifyInclusion(index, TestLogs.entry(0)));
    }

    MapReader nothing = new MapReader(Map.of());
    TiledTree empty = TiledTree.of(TestLogs.checkpoint(0), nothing);
    assertEquals(Rfc6962.EMPTY_ROOT, empty.computeRoot());
    assertEquals(
        new Verification.Invalid(Reason.INDEX_OUT_OF_RANGE),
        empty.verifyInclusion(0, TestLogs.entry(0)));
    assertTrue(empty.verifyConsistency(TestLogs.checkpoint(0)).isValid());
    assertEquals(List.of(), nothing.reads);
    assertSame(empty.checkpoint(), empty.checkpoint());
  }

  @Test
  void proofsFromTilesAreAcceptedByTheVerifier() throws Exception {
    TiledTree tree = TiledTree.of(TestLogs.checkpoint(SPEC_SIZE), new MapReader(specTiles));
    assertTrue(
        ProofVerifier.verifyConsistency(
                1234, SPEC_SIZE, tree.consistencyProof(1234), specTree.rootAt(1234), specRoot)
            .isValid());
  }
}
