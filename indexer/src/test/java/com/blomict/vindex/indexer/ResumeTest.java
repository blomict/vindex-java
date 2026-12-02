package com.blomict.vindex.indexer;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.blomict.vindex.auditor.FirstFieldPerLine;
import com.blomict.vindex.auditor.IndexAuditor;
import com.blomict.vindex.auditor.MapFunction;
import com.blomict.vindex.auditor.WhitespaceFields;
import com.blomict.vindex.client.CheckpointPolicy;
import com.blomict.vindex.note.NoteSigner;
import com.blomict.vindex.tiles.TiledTree;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.util.Objects;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** A restarted server continues its output log only if it reproduces its last state. */
class ResumeTest {

  private static final NoteSigner SIGNER = NoteSigner.generate("example.com/output");
  private static final CheckpointPolicy INPUT =
      CheckpointPolicy.builder(Fixtures.INPUT_ORIGIN).logKey(Fixtures.key("input-log")).build();

  @TempDir Path directory;

  private static TiledTree input(String checkpoint) {
    return TiledTree.of(
        INPUT.verify(Fixtures.file(checkpoint)),
        tile -> {
          try {
            return Fixtures.file("logs/input/" + tile.path());
          } catch (java.io.UncheckedIOException e) {
            throw e.getCause();
          }
        });
  }

  private IndexService service(MapFunction mapFunction, long from) throws IOException {
    return new IndexService(
        IndexBuilder.create(Fixtures.INPUT_ORIGIN, from, mapFunction),
        OutputLog.open(SIGNER, directory),
        16,
        1000);
  }

  @Test
  void continuesItsOwnHistoryAfterARestart() throws IOException {
    IndexService first = service(new WhitespaceFields(), 0);
    first.sync(input("input-checkpoint-1000"));
    byte[] before = first.handle("GET", "/keys", "prefix=golang.org/x/").body();

    // Restarted while the input log is behind the last state: it waits.
    IndexService restarted = service(new WhitespaceFields(), 0);
    assertEquals(503, restarted.handle("GET", "/keys", "key=a").status());
    IndexService.Synced resumed =
        Objects.requireNonNull(restarted.sync(input("input-checkpoint-1000")));
    assertTrue(resumed.resumed());
    assertArrayEquals(before, restarted.handle("GET", "/keys", "prefix=golang.org/x/").body());

    IndexService.Synced next =
        Objects.requireNonNull(restarted.sync(input("logs/input/checkpoint")));
    assertEquals(false, next.resumed());
    assertEquals(3000, next.snapshot().state().inputSize());

    // The output log on disk is one history: the auditor accepts both states.
    OutputLog log = OutputLog.open(SIGNER, directory);
    assertEquals(2, log.size());
    CheckpointPolicy output =
        CheckpointPolicy.builder("example.com/output").logKey(SIGNER.verifierKey()).build();
    TiledTree outputTree =
        TiledTree.of(
            output.verify(Objects.requireNonNull(log.checkpoint())),
            tile -> {
              try {
                return Files.readAllBytes(directory.resolve(tile.path()));
              } catch (NoSuchFileException e) {
                throw new FileNotFoundException(tile.path());
              }
            });
    IndexAuditor auditor = IndexAuditor.create(Fixtures.INPUT_ORIGIN, 0, new WhitespaceFields());
    assertEquals(2, auditor.audit(outputTree, input("logs/input/checkpoint")));
  }

  @Test
  void waitsWhileTheInputLogIsBehindItsLastState() throws IOException {
    service(new WhitespaceFields(), 0).sync(input("logs/input/checkpoint"));
    IndexService restarted = service(new WhitespaceFields(), 0);
    assertNull(restarted.sync(input("input-checkpoint-1000")));
    assertEquals(503, restarted.handle("GET", "/keys", "key=a").status());
    assertTrue(Objects.requireNonNull(restarted.sync(input("logs/input/checkpoint"))).resumed());
  }

  @Test
  void refusesToContinueWithADifferentMappingFunctionOrStart() throws IOException {
    service(new WhitespaceFields(), 0).sync(input("input-checkpoint-1000"));
    IllegalStateException mapping =
        assertThrows(
            IllegalStateException.class,
            () -> service(new FirstFieldPerLine(), 0).sync(input("input-checkpoint-1000")));
    assertTrue(String.valueOf(mapping.getMessage()).contains("does not reproduce"));
    assertThrows(
        IllegalStateException.class,
        () -> service(new WhitespaceFields(), 100).sync(input("input-checkpoint-1000")));
    assertThrows(
        IllegalStateException.class,
        () -> service(new WhitespaceFields(), 2000).sync(input("logs/input/checkpoint")));
  }

  @Test
  void refusesToContinueOverAForkedInputLog() throws IOException {
    service(new WhitespaceFields(), 0).sync(input("logs/input/checkpoint"));
    IllegalStateException e =
        assertThrows(
            IllegalStateException.class,
            () -> service(new WhitespaceFields(), 0).sync(input("input-checkpoint-forked")));
    assertTrue(String.valueOf(e.getMessage()).contains("inconsistent"));
  }

  @Test
  void refusesAnOutputLogWhoseLastEntryIsNotAState() throws IOException {
    OutputLog.open(SIGNER, directory)
        .append("not a state\n".getBytes(java.nio.charset.StandardCharsets.US_ASCII));
    assertThrows(
        IllegalStateException.class,
        () -> service(new WhitespaceFields(), 0).sync(input("logs/input/checkpoint")));
  }
}
