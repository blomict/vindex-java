package com.blomict.vindex.index;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.blomict.vindex.index.GoVindexVectorsTest.Case;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Function;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/** Runs the client against a local server that replays responses verified by the Go client. */
class IndexClientTest {

  private HttpServer server;
  private final Map<String, byte[]> responses = new HashMap<>();
  private final List<String> queries = Collections.synchronizedList(new ArrayList<>());
  private volatile Function<String, Optional<Response>> override = query -> Optional.empty();
  private IndexClient client;

  /** A custom response. */
  static final class Response {
    final int status;
    final String contentType;
    final byte[] body;
    final Map<String, String> headers;

    Response(int status, String contentType, byte[] body, Map<String, String> headers) {
      this.status = status;
      this.contentType = contentType;
      this.body = body;
      this.headers = headers;
    }

    Response(int status) {
      this(status, "text/plain; charset=utf-8", new byte[0], Map.of());
    }

    static Optional<Response> ok(String contentType, byte[] body, Map<String, String> headers) {
      return Optional.of(new Response(200, contentType, body, headers));
    }
  }

  @BeforeEach
  void start() throws IOException {
    for (Case c : GoVindexVectorsTest.cases("keys")) {
      if (c.header().get(1).equals("main")) {
        String query =
            (c.header().get(2).equals("key") ? "key=" : "prefix=")
                + IndexClient.percentEncode(c.header().get(3));
        responses.put("keys?" + query, c.body());
      }
    }
    for (Case c : GoVindexVectorsTest.cases("values")) {
      if (c.header().get(1).equals("main")) {
        String before = c.field("params").split(" ", -1)[2];
        responses.put(
            "values?key=" + IndexClient.percentEncode(c.header().get(2)) + "&before=" + before,
            c.body());
      }
    }
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/index/", this::handle);
    server.start();
    client = IndexClient.create(url(), GoVindexVectorsTest.verifier());
  }

  @AfterEach
  void stop() {
    server.stop(0);
  }

  private URI url() {
    return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/index");
  }

  private void handle(HttpExchange exchange) throws IOException {
    try (exchange) {
      String path = exchange.getRequestURI().getRawPath().substring("/index/".length());
      String query = path + "?" + exchange.getRequestURI().getRawQuery();
      queries.add(query);
      Response custom =
          override
              .apply(query)
              .orElseGet(() -> {
                byte[] body = responses.get(query);
                return body == null
                    ? new Response(404)
                    : new Response(200, "text/plain; charset=utf-8", body, Map.of());
              });
      exchange.getResponseHeaders().set("Content-Type", custom.contentType);
      custom.headers.forEach((k, v) -> exchange.getResponseHeaders().set(k, v));
      exchange.sendResponseHeaders(
          custom.status, custom.body.length == 0 ? -1 : custom.body.length);
      if (custom.body.length > 0) {
        try (OutputStream out = exchange.getResponseBody()) {
          out.write(custom.body);
        }
      }
    }
  }

  @Test
  void looksUpAKeyAndAllItsEntries() throws IOException {
    KeyLookup lookup = client.lookupKey("golang.org/x/crypto");
    assertEquals(1, lookup.matches().size());
    assertEquals(
        List.of(3L, 17L, 250L, 4096L, 9000L, 19999L),
        client.entries(lookup, lookup.matches().get(0), 1000));
    assertEquals("keys?key=golang.org%2Fx%2Fcrypto", queries.get(0));
    // Four entries per page: two pages, newest first.
    assertEquals("values?key=golang.org%2Fx%2Fcrypto&before=20000", queries.get(1));
    assertEquals("values?key=golang.org%2Fx%2Fcrypto&before=250", queries.get(2));
  }

  @Test
  void pagesThroughHundredsOfEntries() throws IOException {
    KeyLookup lookup = client.lookupKey("golang.org/x/net");
    List<Long> expected = new ArrayList<>();
    for (long i = 0; i < 20000; i += 97) {
      expected.add(i);
    }
    assertEquals(expected, client.entries(lookup, lookup.matches().get(0), Integer.MAX_VALUE));
    queries.clear();
    assertEquals(
        expected.subList(expected.size() - 6, expected.size()),
        client.entries(lookup, lookup.matches().get(0), 6));
    assertEquals(2, queries.size());
  }

  @Test
  void looksUpPrefixesAndAbsentKeys() throws IOException {
    KeyLookup prefix = client.lookupPrefix("com.example.");
    assertEquals(
        List.of("com.example.", "com.example.mail.", "com.example.www."),
        prefix.matches().stream().map(KeyMatch::key).toList());
    assertTrue(client.lookupKey("golang.org/x/cryptography").matches().isEmpty());
    assertTrue(client.lookupPrefix("zzz").matches().isEmpty());
    KeyLookup escaped = client.lookupKey("golang.org/x/!text");
    assertEquals(1, escaped.matches().size());
    assertTrue(queries.contains("keys?key=golang.org%2Fx%2F%21text"), queries.toString());
  }

  @Test
  void reportsHttpErrors() {
    for (int status : new int[] {400, 413, 503, 302, 500}) {
      override = query -> Optional.of(new Response(status));
      IndexResponseException e =
          assertThrows(IndexResponseException.class, () -> client.lookupPrefix("com."));
      assertEquals(status, e.status());
    }
    override = query -> Optional.empty();
    IndexResponseException missing =
        assertThrows(
            IndexResponseException.class,
            () -> client.values(client.lookupKey("a").state(), "a", 5, Mpt.EMPTY));
    assertEquals(404, missing.status());
    assertTrue(
        String.valueOf(missing.getMessage()).endsWith("has no entries for this key (HTTP 404)"));
  }

  @Test
  void rejectsWrongContentTypesEncodingsAndSizes() {
    override =
        query ->
            Response.ok("text/html; charset=utf-8", "x".getBytes(StandardCharsets.UTF_8), Map.of());
    assertThrows(IOException.class, () -> client.lookupKey("a"));
    override =
        query ->
            Response.ok(
                "text/plain; charset=utf-8",
                Objects.requireNonNull(responses.get("keys?key=a")),
                Map.of("Content-Encoding", "gzip"));
    assertThrows(IOException.class, () -> client.lookupKey("a"));
    override =
        query ->
            Response.ok(
                "text/plain; charset=utf-8", new byte[IndexClient.MAX_KEYS_RESPONSE + 1], Map.of());
    IOException e = assertThrows(IOException.class, () -> client.lookupKey("a"));
    assertTrue(String.valueOf(e.getMessage()).contains("returned more than"));
  }

  @Test
  void rejectsTamperedResponses() {
    override =
        query -> {
          byte[] body = responses.get(query);
          if (body == null) {
            return Optional.of(new Response(404));
          }
          String text =
              new String(body, StandardCharsets.ISO_8859_1)
                  .replace("com.example.www.", "com.example.wwx.");
          return Response.ok(
              "text/plain; charset=utf-8", text.getBytes(StandardCharsets.ISO_8859_1), Map.of());
        };
    assertThrows(IndexVerificationException.class, () -> client.lookupPrefix("com.example."));
  }

  @Test
  void stopsWhenInterrupted() {
    Thread.currentThread().interrupt();
    try {
      assertThrows(InterruptedIOException.class, () -> client.lookupKey("a"));
      assertTrue(Thread.currentThread().isInterrupted());
    } finally {
      Thread.interrupted();
    }
  }

  @Test
  void validatesArguments() throws IOException {
    assertThrows(IllegalArgumentException.class, () -> client.lookupKey("a b"));
    assertThrows(IllegalArgumentException.class, () -> client.lookupPrefix(""));
    KeyLookup lookup = client.lookupKey("a");
    assertThrows(
        IllegalArgumentException.class, () -> client.values(lookup.state(), "a b", 5, Mpt.EMPTY));
    KeyMatch stranger = new KeyMatch("b", lookup.matches().get(0).valueRoot());
    assertThrows(IllegalArgumentException.class, () -> client.entries(lookup, stranger, 10));
    assertEquals(List.of(), queries.subList(1, queries.size()));
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "ftp://example.com/",
        "/index/",
        "https://example.com/i?x=1",
        "https://example.com/i#f"
      })
  void rejectsIndexUrlsThatAreNotPlainHttp(String url) {
    assertThrows(
        IllegalArgumentException.class,
        () -> IndexClient.create(URI.create(url), GoVindexVectorsTest.verifier()));
  }

  @Test
  void refusesClientsThatFollowRedirects() {
    HttpClient following =
        HttpClient.newBuilder().followRedirects(HttpClient.Redirect.ALWAYS).build();
    assertThrows(
        IllegalArgumentException.class,
        () ->
            IndexClient.create(
                url(), GoVindexVectorsTest.verifier(), following, Duration.ofSeconds(1)));
    IndexClient.create(URI.create("HTTPS://example.com/index/"), GoVindexVectorsTest.verifier());
  }

  @Test
  void percentEncodesEverythingOutsideTheUnreservedSet() {
    assertEquals("AZaz09-._~", IndexClient.percentEncode("AZaz09-._~"));
    assertEquals("%21%2B%2F%25%3F%26%3D%23%3A", IndexClient.percentEncode("!+/%?&=#:"));
    ByteArrayOutputStream all = new ByteArrayOutputStream();
    for (int c = 0x21; c <= 0x7e; c++) {
      all.write(c);
    }
    String encoded = IndexClient.percentEncode(all.toString(StandardCharsets.US_ASCII));
    assertFalse(encoded.contains("+"));
    assertFalse(encoded.contains("/"));
    assertFalse(encoded.contains("&"));
  }

  @Test
  void acceptsOnlyPlainUtf8ContentTypes() {
    assertTrue(IndexClient.isPlainUtf8("text/plain; charset=utf-8"));
    assertTrue(IndexClient.isPlainUtf8("TEXT/PLAIN;CHARSET=UTF-8"));
    assertTrue(IndexClient.isPlainUtf8("text/plain; charset=\"utf-8\""));
    assertFalse(IndexClient.isPlainUtf8("text/plain"));
    assertFalse(IndexClient.isPlainUtf8("text/plain; charset=latin1"));
    assertFalse(IndexClient.isPlainUtf8("text/plain; charset"));
    assertFalse(IndexClient.isPlainUtf8("text/html; charset=utf-8"));
    assertFalse(IndexClient.isPlainUtf8(""));
  }
}
