package com.blomict.vindex.cli;

import static com.blomict.vindex.cli.Glasshouse.OK;
import static com.blomict.vindex.cli.Glasshouse.PASS;

import com.blomict.vindex.auditor.FirstFieldPerLine;
import com.blomict.vindex.auditor.MapFunction;
import com.blomict.vindex.auditor.WhitespaceFields;
import com.blomict.vindex.client.CheckpointPolicy;
import com.blomict.vindex.client.HttpTileReader;
import com.blomict.vindex.client.LogClient;
import com.blomict.vindex.index.IndexState;
import com.blomict.vindex.indexer.IndexBuilder;
import com.blomict.vindex.indexer.IndexServer;
import com.blomict.vindex.note.NoteSigner;
import java.io.IOException;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.FileAlreadyExistsException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.function.Consumer;

/** {@code glasshouse serve} and {@code glasshouse keygen}: running a verifiable index. */
final class ServeCommand {

  private ServeCommand() {}

  static int run(Options options, PrintStream out, PrintStream err, Consumer<IndexServer> serving)
      throws IOException {
    options.allowOnly(
        "input-log",
        "input-log-key",
        "input-origin",
        "from",
        "output-key-file",
        "output-dir",
        "map",
        "listen",
        "page-size",
        "max-prefix-keys",
        "poll-ms");
    List<URI> inputUrls = options.urls("input-log");
    if (inputUrls.isEmpty()) {
      throw new UsageException("--input-log is required");
    }
    Keys inputKeys = Keys.of(options.verifierKeys("input-log-key"), List.of());
    if (inputKeys.logKeys().isEmpty()) {
      throw new UsageException("--input-log-key is required");
    }
    String inputOrigin = options.single("input-origin", inputKeys.logKeys().get(0).name());
    long from = options.number("from", 0, Long.MAX_VALUE, 0);
    NoteSigner signer = signer(Path.of(options.required("output-key-file")));
    MapFunction mapFunction =
        switch (options.single("map", "fields")) {
          case "fields" -> new WhitespaceFields();
          case "first-field" -> new FirstFieldPerLine();
          default -> throw new UsageException("--map must be fields or first-field");
        };
    InetSocketAddress address = address(options.single("listen", "127.0.0.1:8080"));
    IndexServer.Options tuning =
        new IndexServer.Options(
            (int) options.number("page-size", 1, 1_000_000, 1000),
            options.number("max-prefix-keys", 1, Long.MAX_VALUE, 10_000),
            Duration.ofMillis(options.number("poll-ms", 10, 3_600_000, 1000)));
    CheckpointPolicy policy;
    IndexBuilder builder;
    try {
      policy = inputKeys.policy(inputOrigin, 0);
      builder = IndexBuilder.create(inputOrigin, from, mapFunction);
    } catch (IllegalArgumentException e) {
      throw new UsageException(String.valueOf(e.getMessage()));
    }
    LogClient input = LogClient.create(policy, HttpTileReader.create(inputUrls));

    try (IndexServer server =
        IndexServer.start(
            input,
            builder,
            signer,
            options.path("output-dir"),
            address,
            tuning,
            new IndexServer.Listener() {
              @Override
              public void published(IndexState state, long outputSize) {
                out.println(
                    PASS
                        + "state "
                        + (outputSize - 1)
                        + ": input entries ["
                        + state.from()
                        + ", "
                        + state.inputSize()
                        + "), MPT root "
                        + state.mptRoot());
              }

              @Override
              public void resumed(IndexState state, long outputSize) {
                out.println(
                    PASS
                        + "state "
                        + (outputSize - 1)
                        + " reproduced from the input log; serving it again: input entries ["
                        + state.from()
                        + ", "
                        + state.inputSize()
                        + ")");
              }

              @Override
              public void failed(Exception error) {
                err.println("glasshouse: following the input log: " + error.getMessage());
              }
            })) {
      out.println("Serving a verifiable index of " + inputOrigin + " at " + server.url());
      out.println("       output log: " + server.url().resolve("output/"));
      out.println("       output log key: " + server.outputLogKey());
      serving.accept(server);
    }
    return OK;
  }

  static int keygen(Options options, PrintStream out) throws IOException {
    options.allowOnly("name", "out");
    NoteSigner signer;
    try {
      signer = NoteSigner.generate(options.required("name"));
    } catch (IllegalArgumentException e) {
      throw new UsageException("--name is not a valid key name");
    }
    Path file = Path.of(options.required("out"));
    try {
      Files.writeString(
          file,
          signer.encodedPrivateKey() + "\n",
          StandardCharsets.US_ASCII,
          StandardOpenOption.CREATE_NEW,
          StandardOpenOption.WRITE);
    } catch (FileAlreadyExistsException e) {
      throw new UsageException(file + " already exists; not overwriting a key");
    }
    out.println("Private key written to " + file + "; keep it secret.");
    out.println("Verifier key: " + signer.verifierKey());
    return OK;
  }

  /** Blocks until the process is stopped. */
  static void awaitShutdown(IndexServer server) {
    try {
      new CountDownLatch(1).await();
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
    }
  }

  private static NoteSigner signer(Path file) throws IOException {
    try {
      return NoteSigner.parse(Files.readString(file, StandardCharsets.US_ASCII));
    } catch (NoSuchFileException e) {
      throw new UsageException("--output-key-file " + file + " does not exist");
    } catch (IllegalArgumentException e) {
      throw new UsageException("--output-key-file does not hold a private key: " + e.getMessage());
    }
  }

  private static InetSocketAddress address(String listen) {
    int colon = listen.lastIndexOf(':');
    if (colon <= 0) {
      throw new UsageException("--listen must be HOST:PORT");
    }
    int port;
    try {
      port = Integer.parseInt(listen.substring(colon + 1));
    } catch (NumberFormatException e) {
      port = -1;
    }
    if (port < 0 || port > 65535) {
      throw new UsageException("--listen has an invalid port");
    }
    return new InetSocketAddress(listen.substring(0, colon), port);
  }
}
