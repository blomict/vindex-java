package com.blomict.vindex.client;

import com.blomict.vindex.note.SignedNote;
import com.blomict.vindex.tiles.TileId;
import com.blomict.vindex.tiles.TileReader;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.zip.GZIPInputStream;

/**
 * Reads the checkpoint, tiles and entry bundles of a c2sp.org/tlog-tiles log over HTTP.
 *
 * <p>It follows the spec's rules for clients:
 *
 * <ul>
 *   <li>Requests are spread across the log's URL prefixes, and a failed request is retried on the
 *       next prefix. A resource missing everywhere is reported as {@link FileNotFoundException},
 *       which is how {@link com.blomict.vindex.tiles.TiledTree} knows to fall back from a partial
 *       tile to the full one.
 *   <li>Redirects are refused, because the spec forbids logs to send them.
 *   <li>{@code gzip} responses are decompressed, since logs may compress entry bundles without
 *       negotiation.
 * </ul>
 *
 * <p>Responses are untrusted, so their sizes are bounded after decompression: a tile by its width,
 * an entry bundle by 256 entries of at most 65,535 bytes, and a checkpoint by {@link
 * SignedNote#MAX_SIZE}. Their contents are checked by the callers.
 *
 * <p>Instances are safe to share between threads.
 */
public final class HttpTileReader implements TileReader {

  /** The largest possible entry bundle: 256 entries, each with a two-byte length prefix. */
  static final int MAX_BUNDLE_SIZE = TileId.FULL_WIDTH * (2 + 0xffff);

  private static final String USER_AGENT = "vindex-java (+https://github.com/blomict/vindex-java)";

  private final List<URI> prefixes;
  private final HttpClient http;
  private final Duration timeout;
  private final AtomicInteger next = new AtomicInteger();

  private HttpTileReader(List<URI> prefixes, HttpClient http, Duration timeout) {
    this.prefixes = prefixes;
    this.http = http;
    this.timeout = timeout;
  }

  /**
   * Creates a reader for a log served at one or more URL prefixes, with a 10-second connect timeout
   * and a 30-second request timeout.
   *
   * @param prefixes the log's URL prefixes, such as {@code https://example.com/log/}
   * @return the reader
   * @throws IllegalArgumentException if there are no prefixes or one is not an HTTP(S) URL
   */
  public static HttpTileReader create(List<URI> prefixes) {
    HttpClient http =
        HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(10))
            .build();
    return create(prefixes, http, Duration.ofSeconds(30));
  }

  /**
   * Creates a reader that uses the given HTTP client.
   *
   * @param prefixes the log's URL prefixes
   * @param http the client, which must not follow redirects
   * @param timeout the timeout for each request
   * @return the reader
   * @throws IllegalArgumentException if there are no prefixes, one is not an HTTP(S) URL, or the
   *     client follows redirects
   */
  public static HttpTileReader create(List<URI> prefixes, HttpClient http, Duration timeout) {
    if (prefixes.isEmpty()) {
      throw new IllegalArgumentException("at least one URL prefix is required");
    }
    if (http.followRedirects() != HttpClient.Redirect.NEVER) {
      throw new IllegalArgumentException("the HTTP client must not follow redirects");
    }
    List<URI> normalized = new ArrayList<>();
    for (URI prefix : prefixes) {
      String scheme = prefix.getScheme();
      if (!prefix.isAbsolute()
          || prefix.getRawQuery() != null
          || prefix.getRawFragment() != null
          || !("https".equalsIgnoreCase(scheme) || "http".equalsIgnoreCase(scheme))) {
        throw new IllegalArgumentException("URL prefix must be an http or https URL: " + prefix);
      }
      // Without a trailing slash, resolving "tile/0/000" would replace the last path segment.
      String text = prefix.toString();
      normalized.add(URI.create(text.endsWith("/") ? text : text + "/"));
    }
    return new HttpTileReader(List.copyOf(normalized), http, timeout);
  }

  /**
   * Reads a tile or entry bundle.
   *
   * @param tile the tile to read
   * @return its decompressed contents
   * @throws FileNotFoundException if no prefix serves it
   * @throws IOException if it cannot be read from any prefix
   */
  @Override
  public byte[] read(TileId tile) throws IOException {
    int maxSize = tile.isEntryBundle() ? MAX_BUNDLE_SIZE : tile.width() * 32;
    return fetch(tile.path(), maxSize);
  }

  /**
   * Reads the log's latest signed checkpoint, unverified.
   *
   * @return the signed note bytes
   * @throws IOException if it cannot be read from any prefix
   */
  public byte[] readCheckpoint() throws IOException {
    return fetch("checkpoint", SignedNote.MAX_SIZE);
  }

  private byte[] fetch(String path, int maxSize) throws IOException {
    int start = Math.floorMod(next.getAndIncrement(), prefixes.size());
    List<IOException> failures = new ArrayList<>();
    boolean allNotFound = true;
    for (int i = 0; i < prefixes.size(); i++) {
      URI uri = prefixes.get((start + i) % prefixes.size()).resolve(path);
      try {
        return fetchOnce(uri, maxSize);
      } catch (FileNotFoundException e) {
        failures.add(e);
      } catch (InterruptedIOException e) {
        throw e; // the caller wants to stop, not to try the other prefixes
      } catch (IOException e) {
        allNotFound = false;
        failures.add(e);
      }
    }
    IOException failure =
        allNotFound
            ? new FileNotFoundException(path + " was not found at any URL prefix")
            : new IOException(path + " could not be read from any URL prefix");
    failures.forEach(failure::addSuppressed);
    throw failure;
  }

  private byte[] fetchOnce(URI uri, int maxSize) throws IOException {
    HttpRequest request =
        HttpRequest.newBuilder(uri)
            .timeout(timeout)
            .header("Accept-Encoding", "gzip, identity")
            .header("User-Agent", USER_AGENT)
            .GET()
            .build();
    HttpResponse<InputStream> response;
    try {
      response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new InterruptedIOException("interrupted while reading " + uri);
    }
    try (InputStream body = response.body()) {
      int status = response.statusCode();
      if (status == 404) {
        throw new FileNotFoundException(uri + " returned HTTP 404");
      }
      if (status >= 300 && status < 400) {
        throw new IOException(
            uri + " redirected with HTTP " + status + ", which c2sp.org/tlog-tiles forbids");
      }
      if (status != 200) {
        throw new IOException(uri + " returned HTTP " + status);
      }
      String encoding =
          response
              .headers()
              .firstValue("Content-Encoding")
              .orElse("identity")
              .strip()
              .toLowerCase(Locale.ROOT);
      return switch (encoding) {
        case "identity" -> readAtMost(body, maxSize, uri);
        case "gzip" -> {
          try (InputStream gunzipped = new GZIPInputStream(body)) {
            yield readAtMost(gunzipped, maxSize, uri);
          }
        }
        default -> throw new IOException(uri + " used an unsupported Content-Encoding");
      };
    }
  }

  /** Reads a whole stream, failing as soon as it exceeds {@code maxSize} bytes. */
  private static byte[] readAtMost(InputStream in, int maxSize, URI uri) throws IOException {
    byte[] data = in.readNBytes(maxSize + 1);
    if (data.length > maxSize) {
      throw new IOException(uri + " returned more than " + maxSize + " bytes");
    }
    return data;
  }
}
