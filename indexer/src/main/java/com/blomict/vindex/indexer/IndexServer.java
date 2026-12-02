package com.blomict.vindex.indexer;

import com.blomict.vindex.client.LogClient;
import com.blomict.vindex.index.IndexState;
import com.blomict.vindex.note.Checkpoint;
import com.blomict.vindex.note.NoteSigner;
import com.blomict.vindex.note.VerifierKey;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.file.Path;
import java.time.Duration;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.jspecify.annotations.Nullable;

/**
 * A c2sp.org/tlog-vindex server: follows an input log, publishes each new index state to its output
 * log, and answers lookups over HTTP.
 *
 * <p>It serves {@code /keys} and {@code /values} at its root, and its output log as a
 * c2sp.org/tlog-tiles log under {@code /output/}. Input log checkpoints must satisfy the input
 * client's policy and be consistent with every checkpoint seen before; entries are verified against
 * them before they are indexed.
 *
 * <p>Given a directory, the server keeps its output log there and continues it after a restart: it
 * replays the input log up to its last published state and serves again only if the replay
 * reproduces that state exactly. Without one, the output log lives in memory, and a restarted
 * server starts a new history, which clients and auditors see as a fork.
 */
public final class IndexServer implements AutoCloseable {

  /**
   * Tuning for a server.
   *
   * @param pageSize the most entry indices in one values response
   * @param maxPrefixKeys the most keys a prefix lookup may match before it is refused with 413
   * @param poll how long to wait between input log checkpoint fetches
   */
  public record Options(int pageSize, long maxPrefixKeys, Duration poll) {
    /** 1000 entries per page, 10000 keys per prefix lookup, and a checkpoint every second. */
    public static final Options DEFAULTS = new Options(1000, 10_000, Duration.ofSeconds(1));

    /**
     * Checks the options.
     *
     * @throws IllegalArgumentException if a value is not positive
     */
    public Options {
      if (pageSize < 1 || maxPrefixKeys < 1 || poll.isNegative() || poll.isZero()) {
        throw new IllegalArgumentException("server options must be positive");
      }
    }
  }

  /** What the server reports while it runs. */
  public interface Listener {
    /**
     * Called after each state is published.
     *
     * @param state the state
     * @param outputSize the output log's new size
     */
    void published(IndexState state, long outputSize);

    /**
     * Called when a restarted server has reproduced its last published state and serves it again.
     *
     * @param state the state
     * @param outputSize the output log's size
     */
    default void resumed(IndexState state, long outputSize) {}

    /**
     * Called when following the input log fails. The server retries after the poll interval, except
     * after an {@link IllegalStateException}: the input log or the index is not what the published
     * states say, and the server stops following it, serving what it has.
     *
     * @param error what failed
     */
    void failed(Exception error);
  }

  private final HttpServer http;
  private final ExecutorService executor;
  private final LogClient input;
  private final IndexService service;
  private final OutputLog output;
  private final Options options;
  private final Listener listener;
  private final VerifierKey outputLogKey;
  private final Thread follower;
  private volatile boolean closed;

  private IndexServer(
      LogClient input,
      IndexBuilder builder,
      NoteSigner outputSigner,
      @Nullable Path outputDirectory,
      InetSocketAddress address,
      Options options,
      Listener listener)
      throws IOException {
    this.input = input;
    this.output =
        outputDirectory == null
            ? new OutputLog(outputSigner)
            : OutputLog.open(outputSigner, outputDirectory);
    this.service = new IndexService(builder, output, options.pageSize(), options.maxPrefixKeys());
    this.options = options;
    this.listener = listener;
    this.outputLogKey = outputSigner.verifierKey();
    this.http = HttpServer.create(address, 0);
    this.executor = Executors.newVirtualThreadPerTaskExecutor();
    this.follower = Thread.ofVirtual().name("vindex-follower").unstarted(this::follow);
  }

  /**
   * Starts a server.
   *
   * @param input the input log, with its checkpoint policy
   * @param builder an index with nothing published yet, over the input client's log
   * @param outputSigner the output log's key; its name is the output log's origin
   * @param outputDirectory where to keep the output log, or null to keep it in memory only
   * @param address where to listen
   * @param options tuning
   * @param listener told about published states and errors
   * @return the running server
   * @throws IOException if the address cannot be bound, or the output log in the directory cannot
   *     be read or does not verify with the signer's key
   */
  public static IndexServer start(
      LogClient input,
      IndexBuilder builder,
      NoteSigner outputSigner,
      @Nullable Path outputDirectory,
      InetSocketAddress address,
      Options options,
      Listener listener)
      throws IOException {
    IndexServer server =
        new IndexServer(input, builder, outputSigner, outputDirectory, address, options, listener);
    server.http.setExecutor(server.executor);
    server.http.createContext("/", exchange -> respond(server.service, exchange));
    server.http.start();
    server.follower.start();
    return server;
  }

  private void follow() {
    Checkpoint previous = null;
    while (!closed) {
      try {
        Checkpoint latest =
            previous == null ? input.fetchCheckpoint() : input.fetchConsistentCheckpoint(previous);
        IndexService.Synced synced = service.sync(input.tree(latest));
        previous = latest;
        if (synced != null && synced.resumed()) {
          listener.resumed(synced.snapshot().state(), output.size());
        } else if (synced != null) {
          listener.published(synced.snapshot().state(), output.size());
        }
      } catch (IllegalStateException e) {
        listener.failed(e);
        return;
      } catch (IOException | RuntimeException e) {
        if (closed) {
          return;
        }
        listener.failed(e);
      }
      try {
        Thread.sleep(options.poll());
      } catch (InterruptedException e) {
        return;
      }
    }
  }

  private static void respond(IndexService service, HttpExchange exchange) throws IOException {
    try (exchange) {
      URI uri = exchange.getRequestURI();
      IndexService.Response response =
          service.handle(exchange.getRequestMethod(), uri.getRawPath(), uri.getRawQuery());
      exchange.getResponseHeaders().set("Content-Type", response.contentType());
      if (response.status() == 405) {
        exchange.getResponseHeaders().set("Allow", "GET");
      }
      exchange.sendResponseHeaders(response.status(), response.body().length);
      try (OutputStream body = exchange.getResponseBody()) {
        body.write(response.body());
      }
    }
  }

  /**
   * Returns the base URL of the index, which serves {@code keys} and {@code values}; the output log
   * is at {@code output/} under it.
   *
   * @return the URL, ending in a slash
   */
  public URI url() {
    InetSocketAddress address = http.getAddress();
    String host = address.getAddress().isAnyLocalAddress() ? "localhost" : address.getHostString();
    return URI.create("http://" + host + ":" + address.getPort() + "/");
  }

  /**
   * Returns the key that verifies the output log's checkpoints.
   *
   * @return the verifier key
   */
  public VerifierKey outputLogKey() {
    return outputLogKey;
  }

  /** Stops following the input log and serving. */
  @Override
  public void close() {
    closed = true;
    follower.interrupt();
    http.stop(0);
    executor.shutdownNow();
  }
}
