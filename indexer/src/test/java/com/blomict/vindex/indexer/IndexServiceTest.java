package com.blomict.vindex.indexer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.blomict.vindex.auditor.WhitespaceFields;
import com.blomict.vindex.client.CheckpointPolicy;
import com.blomict.vindex.merkle.Rfc6962;
import com.blomict.vindex.note.NoteSigner;
import com.blomict.vindex.tiles.TiledTree;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/** The spec's HTTP status codes and query parsing, as the conformance harness probes them. */
class IndexServiceTest {

  private static IndexService service;
  private static IndexService empty;

  @BeforeAll
  static void index() throws IOException {
    CheckpointPolicy policy =
        CheckpointPolicy.builder(Fixtures.INPUT_ORIGIN).logKey(Fixtures.key("input-log")).build();
    TiledTree input = Fixtures.tree("input", policy);
    NoteSigner signer = NoteSigner.generate("example.com/output");
    service =
        new IndexService(
            IndexBuilder.create(Fixtures.INPUT_ORIGIN, 0, new WhitespaceFields()),
            new OutputLog(signer),
            16,
            50);
    assertEquals(3000, Objects.requireNonNull(service.sync(input)).snapshot().state().inputSize());
    assertNull(service.sync(input), "nothing new");
    empty =
        new IndexService(
            IndexBuilder.create(Fixtures.INPUT_ORIGIN, 0, new WhitespaceFields()),
            new OutputLog(signer),
            16,
            50);
  }

  private static int status(String path, @Nullable String query) {
    return service.handle("GET", path, query).status();
  }

  @Test
  void answersLookups() {
    IndexService.Response response = service.handle("GET", "/keys", "key=golang.org%2Fx%2Fcrypto");
    assertEquals(200, response.status());
    assertEquals("text/plain; charset=utf-8", response.contentType());
    String body = new String(response.body(), StandardCharsets.UTF_8);
    assertTrue(body.contains("\ngolang.org/x/crypto "), body);
    assertEquals(200, status("/keys", "prefix=golang.org/x/"));
    assertEquals(200, status("/keys", "key=absent"));
    assertEquals(200, status("/values", "key=golang.org/x/crypto&before=3000"));
    assertEquals(200, status("/values", "before=1500&key=golang.org/x/crypto&ignored=1"));
  }

  @Test
  void rejectsBadKeysQueries() {
    for (String query :
        new String[] {
          null,
          "",
          "key=",
          "prefix=",
          "key=a&prefix=a",
          "key=a%20b",
          "key=a%00",
          "key=a b",
          "key=" + "x".repeat(1025),
          "key=a&key=a",
          "key=%2",
          "key=%zz",
          "key=%e9",
          "key=caf%C3%A9",
          "key=%１１"
        }) {
      assertEquals(400, status("/keys", query), query);
    }
    assertEquals(400, status("/keys", null));
  }

  @Test
  void decodesPlusAsAPlusSign() {
    String body =
        new String(service.handle("GET", "/keys", "key=a+b").body(), StandardCharsets.UTF_8);
    assertTrue(body.startsWith("c2sp.org/tlog-vindex-keys@v1\nproof "), body);
    assertEquals(Map.of("key", "a+b", "x", ""), IndexService.parseQuery("key=a+b&x"));
    assertEquals(Map.of("key", "a+b"), IndexService.parseQuery("key=a%2Bb"));
    // Every hex digit, at the edges of each range, in both cases.
    assertEquals(
        Map.of("k", "09:AFaf~~"), IndexService.parseQuery("k=%30%39%3a%41%46%61%66%7e%7E"));
    assertEquals(Map.of(), IndexService.parseQuery(""));
    for (String malformed : List.of("k=%", "k=%4", "k=%g0", "k=%0G", "k=%/0", "k=1&k=1", "k=a b")) {
      assertNull(IndexService.parseQuery(malformed), malformed);
    }
  }

  @Test
  void rejectsBadValuesQueries() {
    for (String query :
        new String[] {
          "before=3000",
          "key=a",
          "key=a&before=",
          "key=a&before=0",
          "key=a&before=01",
          "key=a&before=-1",
          "key=a&before=+1",
          "key=a b&before=1",
          "key=a&before=18446744073709551616"
        }) {
      assertEquals(400, status("/values", query), query);
    }
  }

  @Test
  void distinguishesMissingFromNotYetIndexed() {
    assertEquals(404, status("/values", "key=absent&before=3000"));
    assertEquals(404, status("/values", "key=golang.org/x/crypto&before=1"));
    assertEquals(503, status("/values", "key=golang.org/x/crypto&before=3001"));
    assertEquals(503, status("/values", "key=a&before=18446744073709551615"));
    assertEquals(503, empty.handle("GET", "/keys", "key=a").status());
    assertEquals(503, empty.handle("GET", "/values", "key=a&before=1").status());
    assertEquals(404, empty.handle("GET", "/output/checkpoint", null).status());
  }

  @Test
  void refusesPrefixesWithTooManyKeys() {
    assertEquals(413, status("/keys", "prefix=unique/"));
    assertEquals(200, status("/keys", "prefix=unique/12"));
  }

  @Test
  void servesTheOutputLogAndNothingElse() {
    assertEquals(200, status("/output/checkpoint", null));
    IndexService.Response tile = service.handle("GET", "/output/tile/entries/000.p/1", null);
    assertEquals(200, tile.status());
    assertEquals("application/octet-stream", tile.contentType());
    assertEquals(200, status("/output/tile/0/000.p/1", null));
    assertEquals(404, status("/output/tile/0/000.p/2", null));
    assertEquals(404, status("/output/tile/0/000", null));
    assertEquals(404, status("/output/tile/0/x", null));
    assertEquals(404, status("/", null));
    assertEquals(404, status("/keys/", null));
    assertEquals(405, service.handle("POST", "/keys", "key=a").status());
  }

  @Test
  void publishesAStateForAnEmptyInputLog() throws IOException {
    NoteSigner inputSigner = NoteSigner.generate("example.com/empty-input");
    CheckpointPolicy policy =
        CheckpointPolicy.builder("example.com/empty-input")
            .logKey(inputSigner.verifierKey())
            .build();
    byte[] signed =
        inputSigner.sign(
            "example.com/empty-input\n0\n"
                + Base64.getEncoder().encodeToString(Rfc6962.EMPTY_ROOT.toBytes())
                + "\n");
    TiledTree emptyLog =
        TiledTree.of(
            policy.verify(signed),
            tile -> {
              throw new FileNotFoundException(tile.path());
            });
    IndexService fresh =
        new IndexService(
            IndexBuilder.create("example.com/empty-input", 0, new WhitespaceFields()),
            new OutputLog(NoteSigner.generate("example.com/output")),
            16,
            50);
    assertEquals(0, Objects.requireNonNull(fresh.sync(emptyLog)).snapshot().state().inputSize());
    assertNull(fresh.sync(emptyLog), "nothing new");
    assertEquals(200, fresh.handle("GET", "/keys", "key=a").status());
  }
}
