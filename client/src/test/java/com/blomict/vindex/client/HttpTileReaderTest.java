package com.blomict.vindex.client;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertInstanceOf;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.blomict.vindex.note.SignedNote;
import com.blomict.vindex.tiles.TileId;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InterruptedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.time.Duration;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class HttpTileReaderTest {

  private TestServer server;
  private TestServer mirror;

  @BeforeEach
  void start() throws IOException {
    server = new TestServer();
    mirror = new TestServer();
    AndroidLog.serve(server);
    AndroidLog.serve(mirror);
  }

  @AfterEach
  void stop() {
    server.close();
    mirror.close();
  }

  private HttpTileReader reader(TestServer... servers) {
    return HttpTileReader.create(List.of(servers).stream().map(TestServer::prefix).toList());
  }

  @Test
  void readsTilesBundlesAndTheCheckpoint() throws IOException {
    HttpTileReader reader = reader(server);
    assertArrayEquals(AndroidLog.file("checkpoint"), reader.readCheckpoint());
    assertArrayEquals(AndroidLog.file("tile/0/000"), reader.read(TileId.hashes(0, 0, 256)));
    assertArrayEquals(AndroidLog.file("tile/1/000.p/5"), reader.read(TileId.hashes(1, 0, 5)));
    // Served gzipped, returned decompressed.
    assertArrayEquals(AndroidLog.file("tile/entries/000"), reader.read(TileId.entries(0, 256)));
    TestServer.HttpExchangeRecord request = server.requests.get(0);
    assertEquals("gzip, identity", request.acceptEncoding());
    assertTrue(request.userAgent().startsWith("vindex-java"), request.userAgent());
  }

  @Test
  void addsTheMissingTrailingSlashToPrefixes() throws IOException {
    String prefix = server.prefix().toString();
    HttpTileReader reader =
        HttpTileReader.create(List.of(URI.create(prefix.substring(0, prefix.length() - 1))));
    assertArrayEquals(AndroidLog.file("checkpoint"), reader.readCheckpoint());
  }

  @Test
  void reportsMissingResourcesAsFileNotFound() {
    FileNotFoundException e =
        assertThrows(
            FileNotFoundException.class, () -> reader(server).read(TileId.hashes(0, 9, 256)));
    assertEquals("tile/0/009 was not found at any URL prefix", e.getMessage());
    assertEquals(1, e.getSuppressed().length);
  }

  @Test
  void refusesRedirects() {
    server.overrides.put(
        "checkpoint",
        exchange -> {
          exchange.getResponseHeaders().set("Location", mirror.prefix() + "checkpoint");
          TestServer.send(exchange, 302, new byte[0]);
        });
    IOException e = assertThrows(IOException.class, () -> reader(server).readCheckpoint());
    assertFalse(e instanceof FileNotFoundException);
    assertTrue(firstFailure(e).contains("which c2sp.org/tlog-tiles forbids"), firstFailure(e));
    assertEquals(List.of(), mirror.paths());
  }

  @Test
  void triesTheNextPrefixWhenOneFails() throws IOException {
    server.overrides.put(
        "checkpoint", exchange -> TestServer.send(exchange, 503, new byte[] {'x'}));
    HttpTileReader reader = reader(server, mirror);
    for (int i = 0; i < 4; i++) {
      assertArrayEquals(AndroidLog.file("checkpoint"), reader.readCheckpoint());
    }
    // Requests start on alternating prefixes, and every one that hit the broken server moved on.
    assertEquals(2, server.paths().size());
    assertEquals(4, mirror.paths().size());
  }

  @Test
  void spreadsRequestsAcrossPrefixes() throws IOException {
    HttpTileReader reader = reader(server, mirror);
    for (int i = 0; i < 6; i++) {
      reader.read(TileId.hashes(0, 0, 256));
    }
    assertEquals(3, server.paths().size());
    assertEquals(3, mirror.paths().size());
  }

  @Test
  void aResourceMissingOnOnePrefixButBrokenOnAnotherIsAnError() {
    mirror.overrides.put("tile/0/009", exchange -> TestServer.send(exchange, 500, new byte[0]));
    IOException e =
        assertThrows(
            IOException.class, () -> reader(server, mirror).read(TileId.hashes(0, 9, 256)));
    assertFalse(e instanceof FileNotFoundException);
    assertEquals(2, e.getSuppressed().length);
  }

  @Test
  void boundsResponseSizes() {
    server.files.put("tile/1/000.p/5", new byte[5 * 32 + 1]);
    IOException e =
        assertThrows(IOException.class, () -> reader(server).read(TileId.hashes(1, 0, 5)));
    assertTrue(firstFailure(e).endsWith("returned more than 160 bytes"));

    server.files.put("checkpoint", new byte[SignedNote.MAX_SIZE + 1]);
    assertThrows(IOException.class, () -> reader(server).readCheckpoint());
  }

  @Test
  void boundsDecompressedSizesAgainstGzipBombs() {
    // 20 MB of zeros compress to about 20 KB, but exceed the largest possible entry bundle.
    server.files.put("tile/entries/001", new byte[20 << 20]);
    IOException e =
        assertThrows(IOException.class, () -> reader(server).read(TileId.entries(1, 256)));
    assertTrue(
        firstFailure(e)
            .endsWith("returned more than " + HttpTileReader.MAX_BUNDLE_SIZE + " bytes"));
  }

  @Test
  void rejectsUnsupportedEncodingsAndErrors() {
    server.overrides.put(
        "checkpoint",
        exchange -> {
          exchange.getResponseHeaders().set("Content-Encoding", "br");
          TestServer.send(exchange, 200, new byte[] {1});
        });
    server.overrides.put("tile/0/000", exchange -> TestServer.send(exchange, 403, new byte[0]));
    HttpTileReader reader = reader(server);
    IOException encoding = assertThrows(IOException.class, reader::readCheckpoint);
    assertTrue(firstFailure(encoding).contains("unsupported Content-Encoding"));
    IOException forbidden =
        assertThrows(IOException.class, () -> reader.read(TileId.hashes(0, 0, 256)));
    assertTrue(firstFailure(forbidden).endsWith("returned HTTP 403"));
  }

  @Test
  void acceptsUncompressedBundles() throws IOException {
    server.gzipEntryBundles = false;
    assertArrayEquals(
        AndroidLog.file("tile/entries/005.p/118"), reader(server).read(TileId.entries(5, 118)));
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "ftp://example.com/log/",
        "/log/",
        "https://example.com/log/?a=b",
        "https://example.com/log/#x"
      })
  void rejectsPrefixesThatAreNotPlainHttpUrls(String prefix) {
    assertThrows(
        IllegalArgumentException.class, () -> HttpTileReader.create(List.of(URI.create(prefix))));
  }

  @Test
  void acceptsHttpsPrefixes() {
    HttpTileReader.create(List.of(URI.create("HTTPS://example.com/log")));
  }

  @Test
  void rejectsBadConfigurations() {
    assertThrows(IllegalArgumentException.class, () -> HttpTileReader.create(List.of()));
    HttpClient following =
        HttpClient.newBuilder().followRedirects(HttpClient.Redirect.NORMAL).build();
    IllegalArgumentException e =
        assertThrows(
            IllegalArgumentException.class,
            () ->
                HttpTileReader.create(
                    List.of(URI.create("https://example.com/")), following, Duration.ofSeconds(1)));
    assertEquals("the HTTP client must not follow redirects", e.getMessage());
  }

  @Test
  void stopsAtOnceWhenInterrupted() {
    HttpTileReader reader = reader(server, mirror);
    Thread.currentThread().interrupt();
    try {
      assertThrows(InterruptedIOException.class, reader::readCheckpoint);
      assertTrue(Thread.currentThread().isInterrupted());
    } finally {
      Thread.interrupted();
    }
    assertEquals(List.of(), server.paths());
    assertEquals(List.of(), mirror.paths());
  }

  @Test
  void reportsUnreachableServers() {
    URI closed = server.prefix();
    server.close();
    IOException e =
        assertThrows(
            IOException.class, () -> HttpTileReader.create(List.of(closed)).readCheckpoint());
    assertInstanceOf(IOException.class, e.getSuppressed()[0]);
  }

  /** The message of the first prefix's failure, which the reader attaches as suppressed. */
  private static String firstFailure(IOException e) {
    return String.valueOf(e.getSuppressed()[0].getMessage());
  }
}
