package com.blomict.vindex.index;

import com.blomict.vindex.merkle.Hash;
import java.io.IOException;
import java.io.InputStream;
import java.io.InterruptedIOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Locale;

/**
 * Looks up keys in a c2sp.org/tlog-vindex index over HTTP and verifies every response with an
 * {@link IndexVerifier} before returning it.
 *
 * <p>It follows the spec's rules for the {@code /keys} and {@code /values} endpoints: keys are
 * percent-encoded per RFC 3986, redirects are refused, and successful responses must be {@code
 * text/plain; charset=utf-8}. Response sizes are bounded.
 *
 * <p>Instances are immutable and safe to share between threads.
 */
public final class IndexClient {

  /** The largest {@code /keys} response accepted: room for prefix results of thousands of keys. */
  static final int MAX_KEYS_RESPONSE = 16 << 20;

  /** The largest {@code /values} page accepted. */
  static final int MAX_VALUES_RESPONSE = 4 << 20;

  private static final String USER_AGENT = "vindex-java (+https://github.com/blomict/vindex-java)";

  private final URI indexUrl;
  private final IndexVerifier verifier;
  private final HttpClient http;
  private final Duration timeout;

  private IndexClient(URI indexUrl, IndexVerifier verifier, HttpClient http, Duration timeout) {
    this.indexUrl = indexUrl;
    this.verifier = verifier;
    this.http = http;
    this.timeout = timeout;
  }

  /**
   * Creates a client with a 10-second connect timeout and a 30-second request timeout.
   *
   * @param indexUrl the index URL, under which {@code keys} and {@code values} are served
   * @param verifier the verifier for this index
   * @return the client
   * @throws IllegalArgumentException if {@code indexUrl} is not an http or https URL
   */
  public static IndexClient create(URI indexUrl, IndexVerifier verifier) {
    HttpClient http =
        HttpClient.newBuilder()
            .followRedirects(HttpClient.Redirect.NEVER)
            .connectTimeout(Duration.ofSeconds(10))
            .build();
    return create(indexUrl, verifier, http, Duration.ofSeconds(30));
  }

  /**
   * Creates a client that uses the given HTTP client.
   *
   * @param indexUrl the index URL
   * @param verifier the verifier for this index
   * @param http the HTTP client, which must not follow redirects
   * @param timeout the timeout for each request
   * @return the client
   * @throws IllegalArgumentException if {@code indexUrl} is not an http or https URL without a
   *     query or fragment, or the client follows redirects
   */
  public static IndexClient create(
      URI indexUrl, IndexVerifier verifier, HttpClient http, Duration timeout) {
    String scheme = indexUrl.getScheme();
    if (!indexUrl.isAbsolute()
        || indexUrl.getRawQuery() != null
        || indexUrl.getRawFragment() != null
        || !("https".equalsIgnoreCase(scheme) || "http".equalsIgnoreCase(scheme))) {
      throw new IllegalArgumentException("index URL must be an http or https URL: " + indexUrl);
    }
    if (http.followRedirects() != HttpClient.Redirect.NEVER) {
      throw new IllegalArgumentException("the HTTP client must not follow redirects");
    }
    String text = indexUrl.toString();
    URI base = URI.create(text.endsWith("/") ? text : text + "/");
    return new IndexClient(base, verifier, http, timeout);
  }

  /**
   * Looks up one key: either it is in the index, with its value log root, or the index proves it is
   * not.
   *
   * @param key the canonical key
   * @return the verified lookup, with at most one match
   * @throws IllegalArgumentException if {@code key} is not a canonical key
   * @throws IndexVerificationException if the response does not verify
   * @throws IOException if the index cannot be reached or answers with an error
   */
  public KeyLookup lookupKey(String key) throws IOException {
    return lookup(key, LookupMode.KEY);
  }

  /**
   * Looks up every key starting with a prefix, with a proof that none was left out.
   *
   * @param prefix the prefix, itself a canonical key
   * @return the verified lookup, with every matching key in increasing order
   * @throws IllegalArgumentException if {@code prefix} is not a canonical key
   * @throws IndexVerificationException if the response does not verify
   * @throws IndexResponseException with status 413 if the prefix matches more keys than the server
   *     returns, or 400 if it violates the server's prefix policy
   * @throws IOException if the index cannot be reached or answers with an error
   */
  public KeyLookup lookupPrefix(String prefix) throws IOException {
    return lookup(prefix, LookupMode.PREFIX);
  }

  private KeyLookup lookup(String target, LookupMode mode) throws IOException {
    if (!CanonicalKey.isValid(target)) {
      throw new IllegalArgumentException("lookup target is not a canonical key");
    }
    String query = (mode == LookupMode.KEY ? "key=" : "prefix=") + percentEncode(target);
    byte[] body = get("keys?" + query, MAX_KEYS_RESPONSE);
    return verifier.verifyKeys(body, target, mode);
  }

  /**
   * Fetches and verifies one page of a key's value log.
   *
   * @param state the index state of the lookup that found the key
   * @param key the matched key
   * @param before the cursor: the lookup's input size for the first page, then {@link
   *     ValuesPage#nextBefore()}
   * @param valueRoot the root to verify against: the key's value root for the first page, then
   *     {@link ValuesPage#olderRoot()}
   * @return the verified page
   * @throws IndexVerificationException if the page does not verify
   * @throws IOException if the index cannot be reached or answers with an error
   */
  public ValuesPage values(IndexState state, String key, long before, Hash valueRoot)
      throws IOException {
    if (!CanonicalKey.isValid(key)) {
      throw new IllegalArgumentException("key is not a canonical key");
    }
    byte[] body =
        get("values?key=" + percentEncode(key) + "&before=" + before, MAX_VALUES_RESPONSE);
    return verifier.verifyValues(body, valueRoot, state.from(), before);
  }

  /**
   * Fetches every input log entry index at which a matched key appears, verifying each page.
   *
   * @param lookup the lookup that found the key
   * @param match one of its matches
   * @param limit the most entries to fetch, newest first
   * @return the newest entry indices, at most {@code limit}, in increasing order
   * @throws IllegalArgumentException if {@code match} is not one of the lookup's matches
   * @throws IndexVerificationException if a page does not verify
   * @throws IOException if the index cannot be reached or answers with an error
   */
  public List<Long> entries(KeyLookup lookup, KeyMatch match, int limit) throws IOException {
    if (!lookup.matches().contains(match)) {
      throw new IllegalArgumentException("match is not part of the lookup");
    }
    List<List<Long>> pages = new ArrayList<>();
    int count = 0;
    long before = lookup.state().inputSize();
    Hash root = match.valueRoot();
    while (count < limit) {
      ValuesPage page = values(lookup.state(), match.key(), before, root);
      pages.add(page.entryIndices());
      count += page.entryIndices().size();
      Hash older = page.olderRoot();
      if (older == null) {
        break;
      }
      // Each page ends strictly before the previous cursor, so this loop always terminates.
      before = page.nextBefore();
      root = older;
    }
    Collections.reverse(pages);
    List<Long> entries = new ArrayList<>();
    pages.forEach(entries::addAll);
    return List.copyOf(entries.subList(Math.max(0, entries.size() - limit), entries.size()));
  }

  /** Percent-encodes every byte outside the RFC 3986 unreserved set. */
  static String percentEncode(String key) {
    StringBuilder out = new StringBuilder();
    for (byte b : key.getBytes(StandardCharsets.US_ASCII)) {
      char c = (char) b;
      if ((c >= 'A' && c <= 'Z')
          || (c >= 'a' && c <= 'z')
          || (c >= '0' && c <= '9')
          || c == '-'
          || c == '.'
          || c == '_'
          || c == '~') {
        out.append(c);
      } else {
        out.append('%').append(String.format(Locale.ROOT, "%02X", b & 0xff));
      }
    }
    return out.toString();
  }

  private byte[] get(String pathAndQuery, int maxSize) throws IOException {
    URI uri = indexUrl.resolve(pathAndQuery);
    HttpRequest request =
        HttpRequest.newBuilder(uri).timeout(timeout).header("User-Agent", USER_AGENT).GET().build();
    HttpResponse<InputStream> response;
    try {
      response = http.send(request, HttpResponse.BodyHandlers.ofInputStream());
    } catch (InterruptedException e) {
      Thread.currentThread().interrupt();
      throw new InterruptedIOException("interrupted while querying " + uri);
    }
    try (InputStream body = response.body()) {
      int status = response.statusCode();
      if (status != 200) {
        throw new IndexResponseException(status, describe(status, uri));
      }
      String contentType = response.headers().firstValue("Content-Type").orElse("");
      if (!isPlainUtf8(contentType)) {
        throw new IOException(uri + " did not answer with text/plain; charset=utf-8");
      }
      if (!response
          .headers()
          .firstValue("Content-Encoding")
          .orElse("identity")
          .strip()
          .equalsIgnoreCase("identity")) {
        throw new IOException(uri + " used a Content-Encoding the client did not ask for");
      }
      byte[] data = body.readNBytes(maxSize + 1);
      if (data.length > maxSize) {
        throw new IOException(uri + " returned more than " + maxSize + " bytes");
      }
      return data;
    }
  }

  private static String describe(int status, URI uri) {
    return switch (status) {
      case 301, 302, 303, 307, 308 ->
          uri + " redirected with HTTP " + status + ", which c2sp.org/tlog-vindex forbids";
      case 400 -> uri + " rejected the query (HTTP 400): the server's key or prefix policy";
      case 404 -> uri + " has no entries for this key (HTTP 404)";
      case 413 -> uri + " matches more keys than the server returns (HTTP 413)";
      case 503 -> uri + " is not serving an index state yet (HTTP 503)";
      default -> uri + " returned HTTP " + status;
    };
  }

  /** Whether a Content-Type is text/plain with charset utf-8, ignoring case and spacing. */
  static boolean isPlainUtf8(String contentType) {
    String[] parts = contentType.split(";", -1);
    if (!parts[0].strip().equalsIgnoreCase("text/plain")) {
      return false;
    }
    boolean utf8 = false;
    for (int i = 1; i < parts.length; i++) {
      String parameter = parts[i].strip();
      int equals = parameter.indexOf('=');
      if (equals > 0 && parameter.substring(0, equals).strip().equalsIgnoreCase("charset")) {
        String value = parameter.substring(equals + 1).strip();
        if (value.length() >= 2 && value.startsWith("\"") && value.endsWith("\"")) {
          value = value.substring(1, value.length() - 1);
        }
        utf8 = value.equalsIgnoreCase("utf-8");
      }
    }
    return utf8;
  }
}
