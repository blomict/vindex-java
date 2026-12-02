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
import com.blomict.vindex.client.HttpTileReader;
import com.blomict.vindex.client.LogClient;
import com.blomict.vindex.index.IndexClient;
import com.blomict.vindex.index.IndexState;
import com.blomict.vindex.index.IndexVerifier;
import com.blomict.vindex.index.KeyLookup;
import com.blomict.vindex.note.Checkpoint;
import com.blomict.vindex.note.NoteSigner;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Objects;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.jspecify.annotations.Nullable;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** The server end to end: Glasshouse's own verifying client and auditor check what it serves. */
class IndexServerTest {

  private HttpServer inputServer;
  private volatile String inputCheckpoint = "input-checkpoint-1000";
  private final BlockingQueue<IndexState> published = new LinkedBlockingQueue<>();
  private final BlockingQueue<Exception> failures = new LinkedBlockingQueue<>();
  private IndexServer server;
  private final NoteSigner signer = NoteSigner.generate("example.com/glasshouse-output");

  @BeforeEach
  void start() throws IOException {
    inputServer = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    inputServer.createContext(
        "/input/",
        exchange -> {
          try (exchange) {
            String path = exchange.getRequestURI().getPath().substring("/input/".length());
            byte[] data;
            try {
              data =
                  Fixtures.file(path.equals("checkpoint") ? inputCheckpoint : "logs/input/" + path);
            } catch (UncheckedIOException e) {
              exchange.sendResponseHeaders(404, -1);
              return;
            }
            exchange.sendResponseHeaders(200, data.length);
            try (OutputStream body = exchange.getResponseBody()) {
              body.write(data);
            }
          }
        });
    inputServer.start();
    server = startServer(null, new WhitespaceFields());
  }

  private final BlockingQueue<IndexState> resumed = new LinkedBlockingQueue<>();

  private IndexServer startServer(@Nullable Path directory, MapFunction mapFunction)
      throws IOException {
    CheckpointPolicy policy =
        CheckpointPolicy.builder(Fixtures.INPUT_ORIGIN).logKey(Fixtures.key("input-log")).build();
    LogClient input =
        LogClient.create(
            policy,
            HttpTileReader.create(
                List.of(
                    URI.create(
                        "http://127.0.0.1:" + inputServer.getAddress().getPort() + "/input/"))));
    return IndexServer.start(
        input,
        IndexBuilder.create(Fixtures.INPUT_ORIGIN, 0, mapFunction),
        signer,
        directory,
        new InetSocketAddress(InetAddress.getLoopbackAddress(), 0),
        new IndexServer.Options(16, 1000, Duration.ofMillis(20)),
        new IndexServer.Listener() {
          @Override
          public void published(IndexState state, long outputSize) {
            published.add(state);
          }

          @Override
          public void resumed(IndexState state, long outputSize) {
            resumed.add(state);
          }

          @Override
          public void failed(Exception error) {
            failures.add(error);
          }
        });
  }

  @Test
  void continuesItsOutputLogAfterARestart(@TempDir Path directory) throws Exception {
    server.close();
    server = startServer(directory, new WhitespaceFields());
    assertEquals(1000, next().inputSize());
    inputCheckpoint = "logs/input/checkpoint";
    assertEquals(3000, next().inputSize());
    server.close();
    server = startServer(directory, new WhitespaceFields());
    IndexState state = resumed.poll(30, TimeUnit.SECONDS);
    assertEquals(3000, Objects.requireNonNull(state, "resumed").inputSize());
    HttpResponse<String> checkpoint =
        HttpClient.newHttpClient()
            .send(
                HttpRequest.newBuilder(server.url().resolve("output/checkpoint")).build(),
                HttpResponse.BodyHandlers.ofString());
    assertTrue(
        checkpoint.body().startsWith("example.com/glasshouse-output\n2\n"), checkpoint.body());
    assertEquals(List.of(), List.copyOf(failures));
  }

  @Test
  void stopsFollowingWhenItCannotReproduceItsState(@TempDir Path directory) throws Exception {
    server.close();
    server = startServer(directory, new WhitespaceFields());
    next();
    server.close();
    failures.clear();
    server = startServer(directory, new FirstFieldPerLine());
    Exception failure = failures.poll(30, TimeUnit.SECONDS);
    assertTrue(failure instanceof IllegalStateException, String.valueOf(failure));
    assertNull(failures.poll(300, TimeUnit.MILLISECONDS), "the follower stopped");
  }

  @Test
  void validatesItsOptions() {
    Duration second = Duration.ofSeconds(1);
    assertThrows(IllegalArgumentException.class, () -> new IndexServer.Options(0, 1, second));
    assertThrows(IllegalArgumentException.class, () -> new IndexServer.Options(1, 0, second));
    assertThrows(
        IllegalArgumentException.class, () -> new IndexServer.Options(1, 1, Duration.ZERO));
    assertThrows(
        IllegalArgumentException.class,
        () -> new IndexServer.Options(1, 1, Duration.ofSeconds(-1)));
    assertEquals(1000, IndexServer.Options.DEFAULTS.pageSize());
  }

  @AfterEach
  void stop() {
    server.close();
    inputServer.stop(0);
  }

  private IndexState next() throws InterruptedException {
    IndexState state = published.poll(30, TimeUnit.SECONDS);
    if (state == null) {
      throw new AssertionError("no state published; failures: " + failures);
    }
    return state;
  }

  @Test
  void servesLookupsThatTheVerifyingClientAndTheAuditorAccept() throws Exception {
    assertEquals(1000, next().inputSize());
    inputCheckpoint = "logs/input/checkpoint";
    IndexState last = next();
    assertEquals(3000, last.inputSize());
    // One state for the input checkpoint at 3000: the same state the reference index published.
    List<byte[]> honest = Fixtures.entries(Fixtures.tree("honest", Fixtures.outputPolicy()));
    assertArrayEquals(
        honest.get(3),
        ("c2sp.org/tlog-vindex-state@v1\ninput-origin example.com/audit-input\nfrom 0\n"
                + "input-size 3000\ninput-root "
                + java.util.Base64.getEncoder().encodeToString(last.inputRoot().toBytes())
                + "\nmpt-root "
                + java.util.Base64.getEncoder().encodeToString(last.mptRoot().toBytes())
                + "\n")
            .getBytes(java.nio.charset.StandardCharsets.US_ASCII));

    CheckpointPolicy outputPolicy =
        CheckpointPolicy.builder(signer.verifierKey().name()).logKey(server.outputLogKey()).build();
    IndexClient client =
        IndexClient.create(server.url(), IndexVerifier.create(outputPolicy, Fixtures.INPUT_ORIGIN));
    KeyLookup lookup = client.lookupKey("rsc.io/quote");
    assertEquals(1, lookup.matches().size());
    List<Long> entries = client.entries(lookup, lookup.matches().get(0), 100);
    assertTrue(entries.size() > 16, "several pages: " + entries.size());
    assertEquals(0, client.lookupKey("absent").matches().size());
    assertTrue(client.lookupPrefix("golang.org/x/").matches().size() >= 4);

    LogClient output =
        LogClient.create(
            outputPolicy, HttpTileReader.create(List.of(server.url().resolve("output/"))));
    Checkpoint outputCheckpoint = output.fetchCheckpoint();
    assertEquals(2, outputCheckpoint.size());
    CheckpointPolicy inputPolicy =
        CheckpointPolicy.builder(Fixtures.INPUT_ORIGIN).logKey(Fixtures.key("input-log")).build();
    LogClient input =
        LogClient.create(
            inputPolicy,
            HttpTileReader.create(
                List.of(
                    URI.create(
                        "http://127.0.0.1:" + inputServer.getAddress().getPort() + "/input/"))));
    IndexAuditor auditor = IndexAuditor.create(Fixtures.INPUT_ORIGIN, 0, new WhitespaceFields());
    assertEquals(
        2, auditor.audit(output.tree(outputCheckpoint), input.tree(input.fetchCheckpoint())));
    assertEquals(List.of(), List.copyOf(failures));
  }

  @Test
  void keepsServingWhenTheInputLogMisbehaves() throws Exception {
    next();
    // A checkpoint for a different history: rejected, reported, and the old state kept.
    inputCheckpoint = "input-checkpoint-forked";
    Exception failure = failures.poll(30, TimeUnit.SECONDS);
    assertTrue(failure != null, "fork reported");
    HttpResponse<String> response =
        HttpClient.newHttpClient()
            .send(
                HttpRequest.newBuilder(server.url().resolve("keys?key=a")).build(),
                HttpResponse.BodyHandlers.ofString());
    assertEquals(200, response.statusCode());
    assertEquals("text/plain; charset=utf-8", response.headers().firstValue("Content-Type").get());
    assertTrue(response.body().contains("\nindex 0\n"), response.body());
    HttpResponse<String> post =
        HttpClient.newHttpClient()
            .send(
                HttpRequest.newBuilder(server.url().resolve("keys?key=a"))
                    .POST(HttpRequest.BodyPublishers.noBody())
                    .build(),
                HttpResponse.BodyHandlers.ofString());
    assertEquals(405, post.statusCode());
    assertEquals("GET", post.headers().firstValue("Allow").get());
  }
}
