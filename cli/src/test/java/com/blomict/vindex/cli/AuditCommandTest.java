package com.blomict.vindex.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

/** Runs {@code glasshouse audit} against the honest and false indexes written by Go. */
class AuditCommandTest {

  private static final String FIXTURES = "/com/blomict/vindex/auditor/";

  private LocalLog input;
  private LocalLog output;
  private String out = "";
  private String err = "";

  @BeforeEach
  void start() throws IOException {
    input = new LocalLog();
    output = new LocalLog();
    input.serveResources(FIXTURES + "logs/input");
  }

  @AfterEach
  void stop() {
    input.close();
    output.close();
  }

  private static String key(String role) {
    String keys = new String(LocalLog.resource(FIXTURES + "keys.txt"), StandardCharsets.UTF_8);
    return keys.lines()
        .filter(line -> line.startsWith(role + " "))
        .findFirst()
        .orElseThrow()
        .substring(role.length() + 1);
  }

  private int audit(String outputLog, String... extra) {
    output.serveResources(FIXTURES + "logs/" + outputLog);
    List<String> args =
        new ArrayList<>(
            List.of(
                "audit",
                "--output-log",
                output.url(),
                "--output-log-key",
                key("output-log"),
                "--witness",
                key("witness"),
                "--input-log",
                input.url(),
                "--input-log-key",
                key("input-log")));
    args.addAll(List.of(extra));
    if (!args.contains("--quorum")) {
      args.addAll(List.of("--quorum", "1"));
    }
    return run(args.toArray(String[]::new));
  }

  private int run(String... args) {
    ByteArrayOutputStream outBytes = new ByteArrayOutputStream();
    ByteArrayOutputStream errBytes = new ByteArrayOutputStream();
    int code =
        Glasshouse.run(
            args,
            new PrintStream(outBytes, true, StandardCharsets.UTF_8),
            new PrintStream(errBytes, true, StandardCharsets.UTF_8));
    out = outBytes.toString(StandardCharsets.UTF_8).replace(System.lineSeparator(), "\n");
    err = errBytes.toString(StandardCharsets.UTF_8).replace(System.lineSeparator(), "\n");
    return code;
  }

  private void assertContainsInOrder(String... parts) {
    int at = 0;
    for (String part : parts) {
      int found = out.indexOf(part, at);
      assertTrue(found >= 0, "missing \"" + part + "\" in:\n" + out);
      at = found + part.length();
    }
  }

  @Test
  void acceptsEveryStateOfAnHonestIndex() {
    assertEquals(Glasshouse.OK, audit("honest"), out + err);
    assertContainsInOrder(
        "Auditing the index in output log example.com/audit-output, over example.com/audit-input\n",
        "[ ok ] output log checkpoint verified: 4 states, cosigned by at least 1 witness\n",
        "[ ok ] input log checkpoint verified: 3000 entries\n",
        "[ ok ] state 0: entries [0, 0) give 0 keys and MPT root"
            + " 47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=\n",
        "[ ok ] state 1: entries [0, 700) give ",
        "[ ok ] state 3: entries [0, 3000) give ",
        "[ ok ] every state in the output log is true\n");
  }

  @Test
  void acceptsAnIndexOfASuffix() {
    assertEquals(Glasshouse.OK, audit("suffix", "--from", "500"), out + err);
    assertContainsInOrder("[ ok ] state 0: entries [500, 500) give 0 keys", "is true\n");
    assertEquals(Glasshouse.REJECTED, audit("suffix"), out + err);
    assertContainsInOrder("[FAIL] state 0 starts at entry 500, not 0\n");
  }

  @Test
  void pinpointsTheFalseState() {
    assertEquals(Glasshouse.REJECTED, audit("dropped-entry"), out + err);
    assertContainsInOrder(
        "[ ok ] state 2: entries [0, 1500)",
        "[FAIL] state 3 commits to MPT root ",
        ", but input entries [0, 3000) map to ",
        "       the operator published a false state: entry 3 of the output log at this"
            + " checkpoint is the evidence\n");
    assertTrue(!out.contains("state 3: entries"), out);
  }

  @Test
  void catchesAForkedInputLog() {
    assertEquals(Glasshouse.REJECTED, audit("forked-input"), out + err);
    assertContainsInOrder("[ ok ] state 0", "[FAIL] state 1 commits to an input root at size 700");
  }

  @Test
  void waitsForTheInputLogToGrow() {
    input.files.put("checkpoint", LocalLog.resource(FIXTURES + "input-checkpoint-1000"));
    assertEquals(Glasshouse.OK, audit("honest"), out + err);
    assertContainsInOrder(
        "[ ok ] input log checkpoint verified: 1000 entries\n",
        "[ ok ] state 1: entries [0, 700)",
        "       state 2 covers input entries beyond the input checkpoint; audit again later\n");
  }

  @Test
  void rejectsAnOutputCheckpointWithoutEnoughWitnesses() {
    assertEquals(Glasshouse.USAGE, audit("honest", "--quorum", "2"), out + err);
    assertTrue(err.contains("witness quorum"), err);
  }

  @Test
  void requiresBothLogsAndTheirKeys() {
    assertEquals(Glasshouse.USAGE, run("audit"));
    assertTrue(err.contains("--output-log is required"), err);
    assertEquals(Glasshouse.USAGE, run("audit", "--output-log", "http://x/"));
    assertTrue(err.contains("--input-log is required"), err);
    assertEquals(
        Glasshouse.USAGE, run("audit", "--output-log", "http://x/", "--input-log", "http://y/"));
    assertTrue(err.contains("--output-log-key is required"), err);
    assertEquals(
        Glasshouse.USAGE,
        run(
            "audit",
            "--output-log",
            "http://x/",
            "--input-log",
            "http://y/",
            "--output-log-key",
            key("output-log")));
    assertTrue(err.contains("--input-log-key is required"), err);
    assertEquals(Glasshouse.USAGE, run("audit", "--output-log", "http://x/ y"));
    assertTrue(err.contains("--output-log is not a valid URL"), err);
  }
}
