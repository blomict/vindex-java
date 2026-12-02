package com.blomict.vindex.client;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.blomict.vindex.merkle.Verification;
import com.blomict.vindex.note.Checkpoint;
import com.blomict.vindex.tiles.TiledTree;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class LogClientTest {

  private TestServer server;

  @BeforeEach
  void start() throws IOException {
    server = new TestServer();
  }

  @AfterEach
  void stop() {
    server.close();
  }

  private LogClient androidClient() {
    AndroidLog.serve(server);
    return LogClient.create(AndroidLog.policy(2), HttpTileReader.create(List.of(server.prefix())));
  }

  @Test
  void verifiesEveryEntryOfTheLiveLogsFirstAndLastBundles() throws IOException {
    LogClient client = androidClient();
    Checkpoint checkpoint = client.fetchCheckpoint();
    TiledTree tree = client.tree(checkpoint);
    List<byte[]> first = tree.readEntries(0);
    List<byte[]> last = tree.readEntries(5);
    assertEquals(256, first.size());
    assertEquals(118, last.size());
    // Each entry is an APK record: its SHA-256, the hash type, the package name and the version.
    String entry = new String(first.get(0), StandardCharsets.UTF_8);
    assertEquals(
        """
        96817f3ca01f2b370d7425d51e493ac17d4dfb2940866602c0a489138104f92f
        SHA256(APK)
        com.google.android.media.swcodec
        372042340
        """,
        entry);
    assertTrue(tree.verifyInclusion(0, first.get(0)).isValid());
    assertTrue(tree.verifyInclusion(AndroidLog.SIZE - 1, last.get(117)).isValid());
    byte[] tampered = first.get(0).clone();
    tampered[0] ^= 1;
    assertEquals(
        new Verification.Invalid(Verification.Reason.ROOT_MISMATCH),
        tree.verifyInclusion(0, tampered));
  }

  @Test
  void acceptsALogThatOnlyAppended() throws IOException {
    SyntheticLog log = new SyntheticLog();
    LogClient client =
        LogClient.create(log.policy(), HttpTileReader.create(List.of(server.prefix())));
    log.serve(server, "entry", 300);
    Checkpoint previous = client.fetchCheckpoint();
    log.serve(server, "entry", 70_000);
    Checkpoint latest = client.fetchConsistentCheckpoint(previous);
    assertEquals(70_000, latest.size());
    assertEquals(70_000, client.fetchConsistentCheckpoint(latest).size());
  }

  @Test
  void detectsALogThatRewroteItsHistory() throws IOException {
    SyntheticLog log = new SyntheticLog();
    LogClient client =
        LogClient.create(log.policy(), HttpTileReader.create(List.of(server.prefix())));
    log.serve(server, "entry", 300);
    Checkpoint previous = client.fetchCheckpoint();
    // Same key and origin, but different entries: the log forked its history.
    log.serve(server, "forked", 1000);
    CheckpointRejectedException e =
        assertThrows(
            CheckpointRejectedException.class, () -> client.fetchConsistentCheckpoint(previous));
    assertEquals(
        "latest checkpoint (size 1000) is inconsistent with the previous one (size 300):"
            + " ROOT_MISMATCH",
        e.getMessage());
  }

  @Test
  void detectsALogThatRolledBack() throws IOException {
    SyntheticLog log = new SyntheticLog();
    LogClient client =
        LogClient.create(log.policy(), HttpTileReader.create(List.of(server.prefix())));
    log.serve(server, "entry", 1000);
    Checkpoint previous = client.fetchCheckpoint();
    log.serve(server, "entry", 999);
    CheckpointRejectedException e =
        assertThrows(
            CheckpointRejectedException.class, () -> client.fetchConsistentCheckpoint(previous));
    assertTrue(
        String.valueOf(e.getMessage()).endsWith("OLD_SIZE_EXCEEDS_NEW_SIZE"), e.getMessage());
  }

  @Test
  void refusesCheckpointsOfOtherLogs() throws IOException {
    LogClient android = androidClient();
    SyntheticLog log = new SyntheticLog();
    Checkpoint other = log.policy().verify(log.signedCheckpoint("entry", 5));
    assertThrows(IllegalArgumentException.class, () -> android.tree(other));
    assertThrows(IllegalArgumentException.class, () -> android.fetchConsistentCheckpoint(other));
  }

  @Test
  void readsTheSnapshotCheckpointBytesUnchanged() throws IOException {
    androidClient();
    assertArrayEquals(
        AndroidLog.file("checkpoint"),
        HttpTileReader.create(List.of(server.prefix())).readCheckpoint());
  }
}
