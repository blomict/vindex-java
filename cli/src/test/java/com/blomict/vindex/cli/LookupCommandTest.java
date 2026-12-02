package com.blomict.vindex.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Runs {@code glasshouse lookup} against a local replay of responses verified by Go. */
class LookupCommandTest {

  private final Map<String, String> config = new HashMap<>();
  private final Map<String, byte[]> responses = new HashMap<>();
  private volatile boolean tamper;
  private HttpServer server;
  private String out = "";
  private String err = "";

  @BeforeEach
  void start() throws IOException {
    String vectors =
        new String(
            LocalLog.resource("/com/blomict/vindex/index/go-vindex-vectors.txt"),
            StandardCharsets.UTF_8);
    List<String> header = List.of();
    String body = "";
    String params = "";
    for (String line : vectors.lines().toList()) {
      String[] f = line.split(" ", -1);
      switch (f[0]) {
        case "config" -> config.put(f[1], line.substring(("config " + f[1] + " ").length()));
        case "case" -> header = List.of(f).subList(1, f.length);
        case "body" -> body = f[1];
        case "params" -> params = line;
        case "end" -> {
          if (header.size() == 4 && header.get(0).equals("keys") && header.get(1).equals("main")) {
            String query =
                (header.get(2).equals("key") ? "key=" : "prefix=") + encode(header.get(3));
            responses.put("keys?" + query, Base64.getDecoder().decode(body));
          } else if (header.get(0).equals("values") && header.get(1).equals("main")) {
            String before = params.split(" ", -1)[3];
            responses.put(
                "values?key=" + encode(header.get(2)) + "&before=" + before,
                Base64.getDecoder().decode(body));
          }
        }
        default -> {}
      }
    }
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/index/", this::handle);
    server.start();
  }

  @AfterEach
  void stop() {
    server.stop(0);
  }

  private static String encode(String key) {
    StringBuilder s = new StringBuilder();
    for (int i = 0; i < key.length(); i++) {
      char c = key.charAt(i);
      if (Character.isLetterOrDigit(c) || "-._~".indexOf(c) >= 0) {
        s.append(c);
      } else {
        s.append('%').append(String.format(java.util.Locale.ROOT, "%02X", (int) c));
      }
    }
    return s.toString();
  }

  private void handle(HttpExchange exchange) throws IOException {
    try (exchange) {
      String query =
          exchange.getRequestURI().getRawPath().substring("/index/".length())
              + "?"
              + exchange.getRequestURI().getRawQuery();
      byte[] body = responses.get(query);
      if (body == null) {
        exchange.sendResponseHeaders(404, -1);
        return;
      }
      if (tamper) {
        body =
            new String(body, StandardCharsets.ISO_8859_1)
                .replace("com.example.www.", "com.example.wwx.")
                .getBytes(StandardCharsets.ISO_8859_1);
      }
      exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
      exchange.sendResponseHeaders(200, body.length);
      try (OutputStream o = exchange.getResponseBody()) {
        o.write(body);
      }
    }
  }

  private String url() {
    return "http://127.0.0.1:" + server.getAddress().getPort() + "/index/";
  }

  private int lookup(String... extra) {
    List<String> args =
        new ArrayList<>(
            List.of(
                "lookup",
                "--index",
                url(),
                "--output-log-key",
                Objects.requireNonNull(config.get("log-key")),
                "--witness",
                Objects.requireNonNull(config.get("witness-key")),
                "--quorum",
                "1",
                "--input-origin",
                Objects.requireNonNull(config.get("input-origin"))));
    args.addAll(List.of(extra));
    ByteArrayOutputStream o = new ByteArrayOutputStream();
    ByteArrayOutputStream e = new ByteArrayOutputStream();
    int code =
        Glasshouse.run(
            args.toArray(String[]::new),
            new PrintStream(o, true, StandardCharsets.UTF_8),
            new PrintStream(e, true, StandardCharsets.UTF_8));
    out = o.toString(StandardCharsets.UTF_8).replace(System.lineSeparator(), "\n");
    err = e.toString(StandardCharsets.UTF_8).replace(System.lineSeparator(), "\n");
    return code;
  }

  @Test
  void looksUpAKeyWithItsEntries() {
    assertEquals(Glasshouse.OK, lookup("--key", "golang.org/x/crypto"), out + err);
    assertTrue(
        out.contains(
            "[ ok ] index state is the latest entry of output log example.com/vindex-output"
                + " (size 3), signed by the log and cosigned by at least 1 witness\n"),
        out);
    assertTrue(out.contains("       it covers input log entries [0, 20000), MPT root "), out);
    assertTrue(
        out.contains("[ ok ] golang.org/x/crypto is in the index (inclusion proof verified)"), out);
    assertTrue(
        out.contains(
            "[ ok ] 6 entries verified against the key's value log: 3, 17, 250, 4096, 9000, 19999"),
        out);
  }

  @Test
  void limitsEntriesToTheNewest() {
    assertEquals(Glasshouse.OK, lookup("--key", "golang.org/x/net", "--entries", "3"));
    assertTrue(
        out.contains(
            "[ ok ] newest 3 entries verified against the key's value log: 19788, 19885, 19982"),
        out);
  }

  @Test
  void looksUpAPrefix() {
    assertEquals(Glasshouse.OK, lookup("--prefix", "com.example."));
    assertTrue(
        out.contains(
            """
            [ ok ] 3 keys start with com.example., and the proof shows none is missing:
                   com.example.: 3 entries verified against the key's value log: 1, 2, 3
                   com.example.mail.: 1 entry verified against the key's value log: 10
            """),
        out);
    assertEquals(Glasshouse.OK, lookup("--prefix", "golang.org/x/", "--entries", "0"));
    assertTrue(out.contains("       golang.org/x/!text\n       golang.org/x/crypto\n"), out);
  }

  @Test
  void provesAbsence() {
    assertEquals(Glasshouse.OK, lookup("--key", "golang.org/x/cryptography"));
    assertTrue(
        out.contains(
            "[ ok ] golang.org/x/cryptography is not in the index (absence proof verified)"),
        out);
    assertEquals(Glasshouse.OK, lookup("--prefix", "zzz"));
    assertTrue(out.contains("[ ok ] no key starts with zzz (absence proof verified)"), out);
  }

  @Test
  void failsOnATamperedResponse() {
    tamper = true;
    assertEquals(Glasshouse.REJECTED, lookup("--prefix", "com.example."));
    assertTrue(out.contains("[FAIL] "), out);
  }

  @Test
  void reportsAnUnreachableIndex() {
    String url = url();
    server.stop(0);
    List<String> args =
        List.of(
            "lookup",
            "--index",
            url,
            "--output-log-key",
            Objects.requireNonNull(config.get("log-key")),
            "--input-origin",
            "x",
            "--key",
            "a");
    ByteArrayOutputStream e = new ByteArrayOutputStream();
    int code =
        Glasshouse.run(
            args.toArray(String[]::new),
            new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8),
            new PrintStream(e, true, StandardCharsets.UTF_8));
    assertEquals(Glasshouse.UNREACHABLE, code);
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "",
        "--key a --prefix a",
        "--key",
        "--key a b",
        "--key a --entries -1",
        "--key a --quorum 2",
        "--key a --index",
        "--key a --bogus x",
      })
  void rejectsBadUsage(String extra) {
    String[] parts = extra.isEmpty() ? new String[0] : extra.split(" ", -1);
    assertEquals(Glasshouse.USAGE, lookup(parts), out + err);
    assertTrue(err.contains("Run 'glasshouse help' for usage."), err);
  }

  @Test
  void requiresTheIndexAndKeys() {
    for (String[] args :
        new String[][] {
          {
            "lookup",
            "--output-log-key",
            Objects.requireNonNull(config.get("log-key")),
            "--input-origin",
            "x",
            "--key",
            "a"
          },
          {"lookup", "--index", "http://localhost/", "--input-origin", "x", "--key", "a"},
          {
            "lookup",
            "--index",
            "http://localhost/",
            "--output-log-key",
            Objects.requireNonNull(config.get("log-key")),
            "--key",
            "a"
          },
          {
            "lookup",
            "--index",
            "bad^url",
            "--output-log-key",
            Objects.requireNonNull(config.get("log-key")),
            "--input-origin",
            "x",
            "--key",
            "a"
          },
          {
            "lookup",
            "--index",
            "ftp://x/",
            "--output-log-key",
            Objects.requireNonNull(config.get("log-key")),
            "--input-origin",
            "x",
            "--key",
            "a"
          },
        }) {
      ByteArrayOutputStream e = new ByteArrayOutputStream();
      assertEquals(
          Glasshouse.USAGE,
          Glasshouse.run(
              args,
              new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8),
              new PrintStream(e, true, StandardCharsets.UTF_8)),
          String.join(" ", args));
    }
  }
}
