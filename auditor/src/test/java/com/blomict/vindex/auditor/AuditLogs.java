package com.blomict.vindex.auditor;

import com.blomict.vindex.client.CheckpointPolicy;
import com.blomict.vindex.note.Checkpoint;
import com.blomict.vindex.note.VerifierKey;
import com.blomict.vindex.tiles.TileReader;
import com.blomict.vindex.tiles.TiledTree;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.jspecify.annotations.Nullable;

/** The logs written by tools/auditgen: an input log and output logs of honest and false indexes. */
final class AuditLogs {

  static final String INPUT_ORIGIN = "example.com/audit-input";
  static final String OUTPUT_ORIGIN = "example.com/audit-output";
  static final long INPUT_SIZE = 3000;

  /** One output log and the first state an auditor must reject in it, if any. */
  record Expectation(
      String log, long from, long rejectedState, AuditException.@Nullable Reason reason) {
    @Override
    public String toString() {
      return log;
    }
  }

  private AuditLogs() {}

  static byte[] resource(String path) throws IOException {
    String name = "/com/blomict/vindex/auditor/" + path;
    try (InputStream in = AuditLogs.class.getResourceAsStream(name)) {
      if (in == null) {
        throw new FileNotFoundException(name);
      }
      return in.readAllBytes();
    }
  }

  static byte[] file(String path) {
    try {
      return resource(path);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  static String text(String path) {
    return new String(file(path), StandardCharsets.UTF_8);
  }

  static VerifierKey key(String role) {
    for (String line : text("keys.txt").lines().toList()) {
      if (line.startsWith(role + " ")) {
        return VerifierKey.parse(line.substring(role.length() + 1));
      }
    }
    throw new IllegalArgumentException(role);
  }

  static TileReader reader(String log) {
    return tile -> resource("logs/" + log + "/" + tile.path());
  }

  /** The input log at its full size, or at another signed checkpoint. */
  static TiledTree input(String checkpointFile) {
    CheckpointPolicy policy =
        CheckpointPolicy.builder(INPUT_ORIGIN).logKey(key("input-log")).build();
    return TiledTree.of(policy.verify(file(checkpointFile)), reader("input"));
  }

  static TiledTree input() {
    return input("logs/input/checkpoint");
  }

  static Checkpoint outputCheckpoint(String log) {
    return CheckpointPolicy.builder(OUTPUT_ORIGIN)
        .logKey(key("output-log"))
        .witness(key("witness"))
        .witnessQuorum(1)
        .build()
        .verify(file("logs/" + log + "/checkpoint"));
  }

  static TiledTree output(String log) {
    return TiledTree.of(outputCheckpoint(log), reader(log));
  }

  /** The state entries of an output log. */
  static List<byte[]> states(String log) throws IOException {
    TiledTree tree = output(log);
    List<byte[]> states = new ArrayList<>();
    for (long bundle = 0; bundle * 256 < tree.checkpoint().size(); bundle++) {
      states.addAll(tree.readEntries(bundle));
    }
    return states;
  }

  static List<Expectation> expectations() {
    List<Expectation> expectations = new ArrayList<>();
    for (String line : text("expected.txt").lines().toList()) {
      if (line.startsWith("#")) {
        continue;
      }
      String[] fields = line.split(" ", -1);
      boolean honest = fields[2].equals("-");
      expectations.add(
          new Expectation(
              fields[0],
              Long.parseLong(fields[1]),
              honest ? -1 : Long.parseLong(fields[2]),
              honest ? null : AuditException.Reason.valueOf(fields[3])));
    }
    return expectations;
  }
}
