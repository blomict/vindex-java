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
import java.time.Duration;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * A c2sp.org/tlog-vindex server: follows an input log, publishes each new index state to its output
 * log, and answers lookups over HTTP.
 *
 * <p>It serves {@code /keys} and {@code /values} at its root, and its output log as a
 * c2sp.org/tlog-tiles log under {@code /output/}. Input log checkpoints must satisfy the input
 * client's policy and be consistent with every checkpoint seen before; entries are verified against
 * them before they are indexed. The output log is kept in memory: a restarted server starts a new
 * output log, which clients and auditors see as a different history.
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
     * Called when following the input log fails; the server retries after the poll interval.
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
      InetSocketAddress address,
      Options options,
      Listener listener)
      throws IOException {
    this.input = input;
    this.output = new OutputLog(outputSigner);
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
   * @param address where to listen
   * @param options tuning
   * @param listener told about published states and errors
   * @return the running server
   * @throws IOException if the address cannot be bound
   */
  public static IndexServer start(
      LogClient input,
      IndexBuilder builder,
      NoteSigner outputSigner,
      InetSocketAddress address,
      Options options,
      Listener listener)
      throws IOException {
    IndexServer server = new IndexServer(input, builder, outputSigner, address, options, listener);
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
        IndexSnapshot snapshot = service.sync(input.tree(latest));
        previous = latest;
        if (snapshot != null) {
          listener.published(snapshot.state(), output.size());
        }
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
