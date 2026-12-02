package com.blomict.vindex.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.blomict.vindex.indexer.IndexServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Runs {@code glasshouse serve}, then {@code lookup} and {@code audit} against it. */
class ServeCommandTest {

  private static final String FIXTURES = "/com/blomict/vindex/auditor/";

  @TempDir Path dir;
  private LocalLog input;
  private String out = "";
  private String err = "";

  @BeforeEach
  void start() throws IOException {
    input = new LocalLog();
    input.serveResources(FIXTURES + "logs/input");
  }

  @AfterEach
  void stop() {
    input.close();
  }

  private static String inputKey() {
    String keys = new String(LocalLog.resource(FIXTURES + "keys.txt"), StandardCharsets.UTF_8);
    return keys.lines()
        .filter(line -> line.startsWith("input-log "))
        .findFirst()
        .orElseThrow()
        .substring("input-log ".length());
  }

  private volatile ByteArrayOutputStream liveOut = new ByteArrayOutputStream();

  private int run(Consumer<IndexServer> serving, String... args) {
    ByteArrayOutputStream outBytes = new ByteArrayOutputStream();
    liveOut = outBytes;
    ByteArrayOutputStream errBytes = new ByteArrayOutputStream();
    int code =
        Glasshouse.run(
            args,
            new PrintStream(outBytes, true, StandardCharsets.UTF_8),
            new PrintStream(errBytes, true, StandardCharsets.UTF_8),
            serving);
    out = outBytes.toString(StandardCharsets.UTF_8).replace(System.lineSeparator(), "\n");
    err = errBytes.toString(StandardCharsets.UTF_8).replace(System.lineSeparator(), "\n");
    return code;
  }

  private int run(String... args) {
    return run(server -> {}, args);
  }

  private String keygen() {
    Path key = dir.resolve("output.key");
    assertEquals(
        Glasshouse.OK,
        run("keygen", "--name", "example.com/glasshouse-output", "--out", key.toString()),
        err);
    assertTrue(out.startsWith("Private key written to "), out);
    return out.substring(out.indexOf("Verifier key: ") + "Verifier key: ".length()).strip();
  }

  /** Waits until the server has published a state. */
  private static void awaitState(IndexServer server) {
    HttpClient http = HttpClient.newHttpClient();
    for (int i = 0; i < 300; i++) {
      try {
        HttpResponse<Void> response =
            http.send(
                HttpRequest.newBuilder(server.url().resolve("output/checkpoint")).build(),
                HttpResponse.BodyHandlers.discarding());
        if (response.statusCode() == 200) {
          return;
        }
        Thread.sleep(50);
      } catch (IOException e) {
        throw new AssertionError(e);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        throw new AssertionError(e);
      }
    }
    throw new AssertionError("no state published");
  }

  @Test
  void servesAnIndexThatLookupAndAuditVerify() {
    String outputKey = keygen();
    List<String> lookupOut = new ArrayList<>();
    List<String> auditOut = new ArrayList<>();
    int code =
        run(
            server -> {
              awaitState(server);
              String url = server.url().toString();
              ServeCommandTest nested = new ServeCommandTest();
              assertEquals(
                  Glasshouse.OK,
                  nested.run(
                      "lookup",
                      "--index",
                      url,
                      "--output-log-key",
                      outputKey,
                      "--input-origin",
                      "example.com/audit-input",
                      "--prefix",
                      "golang.org/x/",
                      "--entries",
                      "2"),
                  nested.out + nested.err);
              lookupOut.add(nested.out);
              assertEquals(
                  Glasshouse.OK,
                  nested.run(
                      "audit",
                      "--output-log",
                      url + "output/",
                      "--output-log-key",
                      outputKey,
                      "--input-log",
                      input.url(),
                      "--input-log-key",
                      inputKey()),
                  nested.out + nested.err);
              auditOut.add(nested.out);
            },
            "serve",
            "--input-log",
            input.url(),
            "--input-log-key",
            inputKey(),
            "--output-key-file",
            dir.resolve("output.key").toString(),
            "--listen",
            "127.0.0.1:0",
            "--poll-ms",
            "10",
            "--page-size",
            "4");
    assertEquals(Glasshouse.OK, code, out + err);
    assertTrue(
        out.startsWith("Serving a verifiable index of example.com/audit-input at http://"), out);
    assertTrue(out.contains("\n       output log key: " + outputKey + "\n"), out);
    assertTrue(out.contains("[ ok ] state 0: input entries [0, 3000), MPT root "), out);
    assertTrue(lookupOut.get(0).contains("keys start with golang.org/x/"), lookupOut.get(0));
    assertTrue(
        lookupOut.get(0).contains("golang.org/x/crypto: newest 2 entries verified"),
        lookupOut.get(0));
    assertTrue(
        auditOut.get(0).contains("[ ok ] every state in the output log is true\n"),
        auditOut.get(0));
  }

  @Test
  void keygenNeverOverwritesAKey() throws IOException {
    keygen();
    String before = Files.readString(dir.resolve("output.key"));
    assertEquals(
        Glasshouse.USAGE,
        run("keygen", "--name", "example.com/x", "--out", dir.resolve("output.key").toString()));
    assertTrue(err.contains("already exists"), err);
    assertEquals(before, Files.readString(dir.resolve("output.key")));
    assertEquals(Glasshouse.USAGE, run("keygen", "--name", "a b", "--out", "x"));
    assertTrue(err.contains("not a valid key name"), err);
  }

  @Test
  void rejectsBadServeOptions() throws IOException {
    keygen();
    String key = dir.resolve("output.key").toString();
    Path garbage = Files.writeString(dir.resolve("garbage.key"), "not a key\n");
    String[][] cases = {
      {"serve"},
      {"serve", "--input-log", "http://x/"},
      {"serve", "--input-log", "http://x/", "--input-log-key", inputKey()},
      {
        "serve",
        "--input-log",
        "http://x/",
        "--input-log-key",
        inputKey(),
        "--output-key-file",
        "missing"
      },
      {
        "serve",
        "--input-log",
        "http://x/",
        "--input-log-key",
        inputKey(),
        "--output-key-file",
        garbage.toString()
      },
      {
        "serve",
        "--input-log",
        "http://x/",
        "--input-log-key",
        inputKey(),
        "--output-key-file",
        key,
        "--map",
        "wasm"
      },
      {
        "serve",
        "--input-log",
        "http://x/",
        "--input-log-key",
        inputKey(),
        "--output-key-file",
        key,
        "--listen",
        "8080"
      },
      {
        "serve",
        "--input-log",
        "http://x/",
        "--input-log-key",
        inputKey(),
        "--output-key-file",
        key,
        "--listen",
        "h:99999"
      },
      {
        "serve",
        "--input-log",
        "http://x/",
        "--input-log-key",
        inputKey(),
        "--output-key-file",
        key,
        "--listen",
        "h:x"
      },
      {
        "serve",
        "--input-log",
        "http://x/",
        "--input-log-key",
        inputKey(),
        "--output-key-file",
        key,
        "--input-origin",
        " bad"
      },
    };
    String[] messages = {
      "--input-log is required",
      "--input-log-key is required",
      "--output-key-file is required",
      "does not exist",
      "does not hold a private key",
      "--map must be fields or first-field",
      "--listen must be HOST:PORT",
      "--listen has an invalid port",
      "--listen has an invalid port",
      "",
    };
    for (int i = 0; i < cases.length; i++) {
      assertEquals(Glasshouse.USAGE, run(cases[i]), String.join(" ", cases[i]));
      assertTrue(err.contains(messages[i]), err);
    }
  }

  @Test
  void indexesTheFirstFieldOfEachLine() {
    keygen();
    int code =
        run(
            server -> awaitState(server),
            "serve",
            "--input-log",
            input.url(),
            "--input-log-key",
            inputKey(),
            "--output-key-file",
            dir.resolve("output.key").toString(),
            "--listen",
            "127.0.0.1:0",
            "--poll-ms",
            "10",
            "--map",
            "first-field",
            "--from",
            "500");
    assertEquals(Glasshouse.OK, code, out + err);
    assertTrue(out.contains("[ ok ] state 0: input entries [500, 3000)"), out);
  }

  /** Waits until the running command has printed a text. */
  private void awaitOutput(String text) {
    for (int i = 0; i < 600; i++) {
      if (liveOut.toString(StandardCharsets.UTF_8).contains(text)) {
        return;
      }
      try {
        Thread.sleep(50);
      } catch (InterruptedException e) {
        Thread.currentThread().interrupt();
        throw new AssertionError(e);
      }
    }
    throw new AssertionError("never printed " + text);
  }

  @Test
  void continuesItsOutputLogAfterARestart() {
    keygen();
    String[] args = {
      "serve",
      "--input-log",
      input.url(),
      "--input-log-key",
      inputKey(),
      "--output-key-file",
      dir.resolve("output.key").toString(),
      "--output-dir",
      dir.resolve("output").toString(),
      "--listen",
      "127.0.0.1:0",
      "--poll-ms",
      "10"
    };
    assertEquals(Glasshouse.OK, run(ServeCommandTest::awaitState, args), out + err);
    assertTrue(out.contains("[ ok ] state 0: input entries [0, 3000)"), out);
    assertTrue(Files.exists(dir.resolve("output/checkpoint")));
    assertEquals(Glasshouse.OK, run(server -> awaitOutput("reproduced"), args), out + err);
    assertTrue(
        out.contains(
            "[ ok ] state 0 reproduced from the input log; serving it again: input entries [0,"
                + " 3000)"),
        out);
  }
}
