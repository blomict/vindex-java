package com.blomict.vindex.indexer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.blomict.vindex.client.CheckpointPolicy;
import com.blomict.vindex.note.Checkpoint;
import com.blomict.vindex.note.NoteSigner;
import com.blomict.vindex.tiles.TileId;
import com.blomict.vindex.tiles.TiledTree;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class OutputLogTest {

  private static final NoteSigner SIGNER = NoteSigner.generate("example.com/output");

  private static byte[] entry(int i) {
    return ("state " + i + "\n").getBytes(StandardCharsets.US_ASCII);
  }

  /** A client that reads the log only through its tiles and checkpoints. */
  @Test
  void servesTilesThatProveEveryCheckpoint() throws IOException {
    OutputLog log = new OutputLog(SIGNER);
    assertNull(log.checkpoint());
    CheckpointPolicy policy =
        CheckpointPolicy.builder("example.com/output").logKey(SIGNER.verifierKey()).build();
    List<Checkpoint> checkpoints = new ArrayList<>();
    for (int i = 0; i < 600; i++) {
      byte[] published = log.append(entry(i)).checkpoint();
      assertArrayEquals(published, log.checkpoint());
      checkpoints.add(policy.verify(published));
    }
    assertEquals(600, log.size());
    for (int size : new int[] {1, 255, 256, 257, 511, 600}) {
      Checkpoint checkpoint = checkpoints.get(size - 1);
      TiledTree tree =
          TiledTree.of(
              checkpoint,
              tile -> {
                byte[] data = log.tile(tile);
                if (data == null) {
                  throw new FileNotFoundException(tile.path());
                }
                return data;
              });
      List<byte[]> entries = new ArrayList<>();
      for (long b = 0; b * 256 < size; b++) {
        entries.addAll(tree.readEntries(b));
      }
      assertEquals(size, entries.size());
      assertArrayEquals(entry(size - 1), entries.get(size - 1));
      for (Checkpoint older : checkpoints.subList(0, size)) {
        assertTrue(tree.verifyConsistency(older).isValid());
      }
    }
  }

  @Test
  void refusesTilesNoCheckpointCovers() throws IOException {
    OutputLog log = new OutputLog(SIGNER);
    for (int i = 0; i < 300; i++) {
      log.append(entry(i));
    }
    assertNull(log.tile(TileId.entries(1, 45)));
    assertEquals(true, log.tile(TileId.entries(1, 44)) != null);
    assertNull(log.tile(TileId.hashes(0, 1, 45)));
    assertNull(log.tile(TileId.hashes(1, 0, 2)));
    assertEquals(32, Objects.requireNonNull(log.tile(TileId.hashes(1, 0, 1))).length);
    assertNull(log.tile(TileId.hashes(7, 0, 1)));
  }

  @Test
  void provesTheLatestEntryWithEachAppend() throws IOException {
    OutputLog log = new OutputLog(SIGNER);
    log.append(entry(0));
    byte[] proof = log.append(entry(1)).tlogProof();
    String text = new String(proof, StandardCharsets.UTF_8);
    assertTrue(text.startsWith("c2sp.org/tlog-proof@v1\nextra c3RhdGUgMQo=\nindex 1\n"), text);
  }

  /** A static tlog-tiles directory, read only through its files. */
  private static TiledTree onDisk(Path directory, Checkpoint checkpoint) {
    return TiledTree.of(
        checkpoint,
        tile -> {
          try {
            return Files.readAllBytes(directory.resolve(tile.path()));
          } catch (NoSuchFileException e) {
            throw new FileNotFoundException(tile.path());
          }
        });
  }

  @Test
  void persistsAStaticLogThatReopensIntact(@TempDir Path directory) throws IOException {
    OutputLog log = OutputLog.open(SIGNER, directory);
    assertEquals(0, log.size());
    assertNull(log.latest());
    assertNull(log.lastEntry());
    CheckpointPolicy policy =
        CheckpointPolicy.builder("example.com/output").logKey(SIGNER.verifierKey()).build();
    List<Checkpoint> checkpoints = new ArrayList<>();
    for (int i = 0; i < 520; i++) {
      checkpoints.add(policy.verify(log.append(entry(i)).checkpoint()));
    }
    // Every checkpoint ever published is still proven by the files on disk.
    for (Checkpoint checkpoint : checkpoints) {
      TiledTree tree = onDisk(directory, checkpoint);
      List<byte[]> last = tree.readEntries((checkpoint.size() - 1) / 256);
      assertArrayEquals(entry((int) checkpoint.size() - 1), last.get(last.size() - 1));
      assertTrue(tree.verifyConsistency(checkpoints.get(0)).isValid());
    }
    OutputLog reopened = OutputLog.open(SIGNER, directory);
    assertEquals(520, reopened.size());
    assertArrayEquals(log.checkpoint(), reopened.checkpoint());
    assertArrayEquals(entry(519), reopened.lastEntry());
    assertArrayEquals(
        Objects.requireNonNull(log.latest()).tlogProof(),
        Objects.requireNonNull(reopened.latest()).tlogProof());
    reopened.append(entry(520));
    assertEquals(521, policy.verify(Objects.requireNonNull(reopened.checkpoint())).size());
    assertEquals(
        List.of(),
        List.of(Objects.requireNonNull(directory.toFile().list((d, n) -> n.startsWith(".tmp")))));
  }

  @Test
  void refusesALogItCannotVerify(@TempDir Path directory) throws IOException {
    OutputLog log = OutputLog.open(SIGNER, directory);
    for (int i = 0; i < 3; i++) {
      log.append(entry(i));
    }
    NoteSigner other = NoteSigner.generate("example.com/output");
    assertThrows(IOException.class, () -> OutputLog.open(other, directory));
    Path bundle = directory.resolve("tile/entries/000.p/3");
    byte[] data = Files.readAllBytes(bundle);
    data[data.length - 2] ^= 1;
    Files.write(bundle, data);
    assertThrows(IOException.class, () -> OutputLog.open(SIGNER, directory));
  }

  @Test
  void prefixesLongEntriesWithBothLengthBytes() throws IOException {
    OutputLog log = new OutputLog(SIGNER);
    byte[] longEntry = ("state " + "x".repeat(300) + "\n").getBytes(StandardCharsets.US_ASCII);
    log.append(longEntry);
    byte[] bundle = Objects.requireNonNull(log.tile(TileId.entries(0, 1)));
    assertEquals(2 + longEntry.length, bundle.length);
    assertEquals(longEntry.length >>> 8, bundle[0] & 0xff);
    assertEquals(longEntry.length & 0xff, bundle[1] & 0xff);
    CheckpointPolicy policy =
        CheckpointPolicy.builder("example.com/output").logKey(SIGNER.verifierKey()).build();
    TiledTree tree =
        TiledTree.of(
            policy.verify(Objects.requireNonNull(log.checkpoint())),
            tile -> Objects.requireNonNull(log.tile(tile)));
    assertArrayEquals(longEntry, tree.readEntries(0).get(0));
  }
}
