package com.blomict.vindex.cli;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.blomict.vindex.note.SignatureType;
import com.blomict.vindex.note.VerifierKey;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class GlasshouseTest {

  private static final String ANDROID_LOG_KEY =
      "android.transparency.goog/mainline/modules/2026/1+1a8e4064+AfwnHm59rNQTJICchMd7a2W5PQa7nC5h2gTEfq3fhCEI";
  private static final String NAVIGLI =
      "witness.navigli.sunlight.geomys.org+a3e00fe2+BNy/co4C1Hn1p+INwJrfUlgz7W55dSZReusH/GhUhJ/G";

  private LocalLog log;
  private String out = "";
  private String err = "";

  @TempDir Path dir;

  @BeforeEach
  void start() throws IOException {
    log = new LocalLog();
  }

  @AfterEach
  void stop() {
    log.close();
  }

  private int run(String... args) {
    ByteArrayOutputStream outBytes = new ByteArrayOutputStream();
    ByteArrayOutputStream errBytes = new ByteArrayOutputStream();
    int code =
        Glasshouse.run(
            args,
            new PrintStream(outBytes, true, StandardCharsets.UTF_8),
            new PrintStream(errBytes, true, StandardCharsets.UTF_8));
    // println ends lines with \r\n on Windows.
    out = outBytes.toString(StandardCharsets.UTF_8).replace(System.lineSeparator(), "\n");
    err = errBytes.toString(StandardCharsets.UTF_8).replace(System.lineSeparator(), "\n");
    return code;
  }

  @Test
  void demoVerifiesTheAndroidLogWithBothWitnesses() {
    log.serveAndroidSnapshot();
    assertEquals(Glasshouse.OK, run("demo", "--url", log.url()), out + err);
    assertContainsInOrder(
        "[ ok ] pinned checkpoint of 2026-12-02 verified: 1398 entries",
        "[ ok ] signed by log     android.transparency.goog/mainline/modules/2026/1 (Ed25519)",
        "(ML-DSA-44, post-quantum, 2026-12-0",
        "[ ok ] cosigned by witness witness.navigli.sunlight.geomys.org (Ed25519,",
        "cosigned by at least 2 witnesses",
        "[ ok ] no new entries since the pinned checkpoint, and the same root hash",
        "[ ok ] verified all 118 entries of the newest bundle",
        "#1397  com.google.android.modulemetadata version 370442100, APK SHA-256 3568");
  }

  @Test
  void verifiesAnEntry() {
    log.serveAndroidSnapshot();
    int code =
        run(
            "verify",
            "--url",
            log.url(),
            "--url",
            log.url(),
            "--log-key",
            ANDROID_LOG_KEY,
            "--witness",
            NAVIGLI,
            "--quorum",
            "1",
            "--entry",
            "0");
    assertEquals(Glasshouse.OK, code, out + err);
    assertContainsInOrder(
        "cosigned by at least 1 witness\n",
        "size 1398, root QJE4Y85HWSVm3h0ET6t1hTvmEqT+zZ4D9fR6n5DsCbI=",
        "[ ok ] entry 0 is in the log:",
        "       com.google.android.media.swcodec");
  }

  @Test
  void anEntryBeyondTheLogFails() {
    log.serveAndroidSnapshot();
    int code = run("verify", "--url", log.url(), "--log-key", ANDROID_LOG_KEY, "--entry", "1398");
    assertEquals(Glasshouse.REJECTED, code);
    assertTrue(out.contains("[FAIL] entry 1398 is not in the log, which has 1398"), out);
    assertTrue(out.contains("signed by the log (no witnesses required)"), out);
  }

  @Test
  void remembersTheCheckpointAndCatchesARewrittenHistory() throws IOException {
    Path state = dir.resolve("state");
    String key = log.verifierKey.toString();

    log.serveSynthetic("entry", 300);
    assertEquals(
        Glasshouse.OK,
        run("verify", "--url", log.url(), "--log-key", key, "--state", state.toString()));
    assertTrue(out.contains("[ ok ] saved this checkpoint to"), out);

    log.serveSynthetic("entry", 1000);
    assertEquals(
        Glasshouse.OK,
        run("verify", "--url", log.url(), "--log-key", key, "--state", state.toString()));
    assertContainsInOrder(
        "[ ok ] saved checkpoint verified: 300 entries",
        "[ ok ] the log only appended since the saved checkpoint: 300 -> 1000 entries");
    byte[] trusted = Files.readAllBytes(state);

    log.serveSynthetic("forked", 1200);
    assertEquals(
        Glasshouse.REJECTED,
        run("verify", "--url", log.url(), "--log-key", key, "--state", state.toString()));
    assertTrue(
        out.contains(
            "[FAIL] the log is inconsistent with the saved checkpoint (1000 -> 1200 entries:"
                + " ROOT_MISMATCH). It rewrote its history or is showing you a different view."),
        out);
    // The evidence is kept: the state still holds the last checkpoint that was consistent.
    assertArrayEquals(trusted, Files.readAllBytes(state));
    assertFalse(out.contains("saved this checkpoint"), out);
  }

  @Test
  void rejectsACheckpointSignedByAnotherKey() throws IOException {
    try (LocalLog impostor = new LocalLog()) {
      impostor.serveSynthetic("entry", 10);
      int code = run("verify", "--url", impostor.url(), "--log-key", log.verifierKey.toString());
      assertEquals(Glasshouse.REJECTED, code);
      assertTrue(out.startsWith("[FAIL] note has no signature from a trusted key"), out);
    }
  }

  @Test
  void rejectsTooFewWitnesses() throws IOException {
    log.serveSynthetic("entry", 10);
    VerifierKeyPair witness = VerifierKeyPair.generate();
    int code =
        run(
            "verify",
            "--url",
            log.url(),
            "--log-key",
            log.verifierKey.toString(),
            "--witness",
            witness.vkey(),
            "--quorum",
            "1");
    assertEquals(Glasshouse.REJECTED, code);
    assertTrue(
        out.contains("[FAIL] checkpoint has cosignatures from 0 of the 1 required witnesses"), out);
  }

  @Test
  void reportsAnUnreachableLog() {
    String url = log.url();
    log.close();
    assertEquals(Glasshouse.UNREACHABLE, run("verify", "--url", url, "--log-key", ANDROID_LOG_KEY));
    assertTrue(err.startsWith("glasshouse: checkpoint could not be read from any URL prefix"), err);
  }

  @Test
  void reportsAMissingCheckpointAsUnreachable() {
    assertEquals(
        Glasshouse.UNREACHABLE, run("verify", "--url", log.url(), "--log-key", ANDROID_LOG_KEY));
    assertTrue(err.contains("FileNotFoundException"), err);
  }

  @Test
  void printsTheVersionFromTheModuleDescriptor() {
    assertEquals(Glasshouse.OK, run("--version"));
    assertEquals("glasshouse " + Glasshouse.version() + "\n", out);
    assertEquals(Glasshouse.OK, run("version"));
    assertTrue(out.matches("glasshouse (\\d+\\.\\d+\\.\\d+|development)\n"), out);
  }

  @Test
  void printsHelp() {
    assertEquals(Glasshouse.OK, run("help"));
    assertTrue(out.startsWith("Usage:"), out);
    assertEquals(Glasshouse.USAGE, run());
    assertTrue(err.startsWith("Usage:"), err);
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "nonsense",
        "verify",
        "verify --url http://localhost/",
        "verify --log-key " + ANDROID_LOG_KEY,
        "verify --url http://localhost/ --log-key not-a-key",
        "verify --url http://localhost/ --log-key " + ANDROID_LOG_KEY + " --quorum 1",
        "verify --url http://localhost/ --log-key " + ANDROID_LOG_KEY + " --quorum many",
        "verify --url http://localhost/ --log-key " + ANDROID_LOG_KEY + " --quorum -1",
        "verify --url http://localhost/ --log-key " + ANDROID_LOG_KEY + " --quorum 99999999999",
        "verify --url http://localhost/ --log-key " + ANDROID_LOG_KEY + " --origin a --origin b",
        "verify --url http://localhost/ --log-key " + ANDROID_LOG_KEY + " --entry",
        "verify --url http://localhost/ --log-key " + ANDROID_LOG_KEY + " stray",
        "verify --url http://localhost/ --log-key " + ANDROID_LOG_KEY + " --",
        "verify --url bad^url --log-key " + ANDROID_LOG_KEY,
        "demo --log-key " + ANDROID_LOG_KEY,
      })
  void rejectsBadUsage(String commandLine) {
    assertEquals(Glasshouse.USAGE, run(commandLine.split(" ")), out);
    assertTrue(err.contains("Run 'glasshouse help' for usage."), err);
    assertEquals("", out);
  }

  @Test
  void printsEntriesSafely() {
    assertEquals("base64:AAE=", Glasshouse.printable(new byte[] {0, 1}));
    assertEquals("base64:/w==", Glasshouse.printable(new byte[] {(byte) 0xff}));
    assertEquals(
        "plain text\n", Glasshouse.printable("plain text\n".getBytes(StandardCharsets.UTF_8)));
    assertEquals("base64:YX9i", Glasshouse.printable("a\u007fb".getBytes(StandardCharsets.UTF_8)));
    assertEquals(
        "one\ntwo\nthree\nfour\n",
        Glasshouse.describeApkEntry("one\ntwo\nthree\nfour\n".getBytes(StandardCharsets.UTF_8)));
    assertEquals(
        "not an APK record",
        Glasshouse.describeApkEntry("not an APK record".getBytes(StandardCharsets.UTF_8)));
  }

  private void assertContainsInOrder(String... parts) {
    int from = 0;
    List<String> missing = new ArrayList<>();
    for (String part : parts) {
      int at = out.indexOf(part, from);
      if (at < 0) {
        missing.add(part);
      } else {
        from = at + part.length();
      }
    }
    assertEquals(List.of(), missing, out);
  }

  /** A witness key that never signs anything. */
  record VerifierKeyPair(String vkey) {
    static VerifierKeyPair generate() throws IOException {
      try (LocalLog other = new LocalLog()) {
        return new VerifierKeyPair(
            VerifierKey.of(
                    "example.com/witness",
                    SignatureType.COSIGNATURE_ED25519,
                    other.verifierKey.publicKey())
                .toString());
      }
    }
  }
}
