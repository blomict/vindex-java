package com.blomict.vindex.indexer;

import com.blomict.vindex.codec.MalformedEncodingException;
import com.blomict.vindex.codec.StrictDecimal;
import com.blomict.vindex.index.CanonicalKey;
import com.blomict.vindex.index.IndexState;
import com.blomict.vindex.index.IndexVerificationException;
import com.blomict.vindex.index.LookupMode;
import com.blomict.vindex.merkle.ProofVerifier;
import com.blomict.vindex.merkle.Verification;
import com.blomict.vindex.note.Checkpoint;
import com.blomict.vindex.tiles.TileId;
import com.blomict.vindex.tiles.TiledTree;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * The index server's logic, apart from the network: indexing new input log entries, and answering
 * HTTP requests with the status codes and bodies the spec requires.
 */
final class IndexService {

  static final String TEXT = "text/plain; charset=utf-8";
  static final String BINARY = "application/octet-stream";

  /** An HTTP response. */
  static final class Response {
    private final int status;
    private final String contentType;
    private final byte[] body;

    Response(int status, String contentType, byte[] body) {
      this.status = status;
      this.contentType = contentType;
      this.body = body;
    }

    static Response text(int status, String message) {
      return new Response(status, TEXT, (message + "\n").getBytes(StandardCharsets.UTF_8));
    }

    int status() {
      return status;
    }

    String contentType() {
      return contentType;
    }

    byte[] body() {
      return body;
    }
  }

  /** The latest published state and the proof that it is the output log's latest entry. */
  private static final class Current {
    private final IndexSnapshot snapshot;
    private final byte[] tlogProof;

    Current(IndexSnapshot snapshot, byte[] tlogProof) {
      this.snapshot = snapshot;
      this.tlogProof = tlogProof;
    }

    IndexSnapshot snapshot() {
      return snapshot;
    }

    byte[] tlogProof() {
      return tlogProof;
    }
  }

  private final IndexBuilder builder;
  private final OutputLog output;
  private final int pageSize;
  private final long maxPrefixKeys;
  private volatile @Nullable Current current;

  IndexService(IndexBuilder builder, OutputLog output, int pageSize, long maxPrefixKeys) {
    this.builder = builder;
    this.output = output;
    this.pageSize = pageSize;
    this.maxPrefixKeys = maxPrefixKeys;
  }

  /**
   * The outcome of a sync.
   *
   * @param snapshot the state now served
   * @param resumed whether the state was already published, before a restart, rather than new
   */
  record Synced(IndexSnapshot snapshot, boolean resumed) {}

  /**
   * Indexes the input log up to the tree's checkpoint and publishes a state, if the log grew.
   *
   * <p>If the output log already has states from before a restart, the first sync instead replays
   * the input log up to the last state and checks that it reproduces that state exactly.
   *
   * @return the state now served, or null if there is nothing new
   * @throws IllegalStateException if the input log is inconsistent with the last published state,
   *     or replaying it does not reproduce that state: the server must not continue
   */
  synchronized @Nullable Synced sync(TiledTree input) throws IOException {
    if (current == null && output.size() > 0) {
      return resume(input);
    }
    long size = input.checkpoint().size();
    long indexed = builder.inputSize();
    if (size < indexed || (size == indexed && current != null)) {
      return null;
    }
    indexUpTo(input, size);
    IndexSnapshot snapshot = builder.publish(input.checkpoint().rootHash());
    OutputLog.Published published = output.append(snapshot.stateEntry());
    current = new Current(snapshot, published.tlogProof());
    return new Synced(snapshot, false);
  }

  private @Nullable Synced resume(TiledTree input) throws IOException {
    byte[] lastEntry = Objects.requireNonNull(output.lastEntry());
    IndexState last;
    try {
      last = IndexState.parse(lastEntry);
    } catch (IndexVerificationException e) {
      throw new IllegalStateException("the output log's last entry is not an index state", e);
    }
    long size = last.inputSize();
    Checkpoint latest = input.checkpoint();
    if (latest.size() < size) {
      return null;
    }
    Verification consistency =
        ProofVerifier.verifyConsistency(
            size, latest.size(), input.consistencyProof(size), last.inputRoot(), latest.rootHash());
    if (!consistency.isValid()) {
      throw new IllegalStateException(
          "the input log is inconsistent with the last published state, at size " + size);
    }
    if (builder.inputSize() > size) {
      throw new IllegalStateException("the last published state starts after its own size");
    }
    indexUpTo(input, size);
    IndexSnapshot snapshot = builder.publish(last.inputRoot());
    if (!Arrays.equals(snapshot.stateEntry(), lastEntry)) {
      throw new IllegalStateException(
          "replaying the input log does not reproduce the last published state;"
              + " were the mapping function, input origin or start index changed?");
    }
    current = new Current(snapshot, Objects.requireNonNull(output.latest()).tlogProof());
    return new Synced(snapshot, true);
  }

  private void indexUpTo(TiledTree input, long size) throws IOException {
    while (builder.inputSize() < size) {
      long next = builder.inputSize();
      List<byte[]> bundle = input.readEntries(next / TileId.FULL_WIDTH);
      for (int i = (int) (next % TileId.FULL_WIDTH);
          i < bundle.size() && builder.inputSize() < size;
          i++) {
        builder.append(bundle.get(i));
      }
    }
  }

  Response handle(String method, String path, @Nullable String rawQuery) {
    if (!method.equals("GET")) {
      return Response.text(405, "only GET is supported");
    }
    return switch (path) {
      case "/keys" -> keys(rawQuery);
      case "/values" -> values(rawQuery);
      case "/output/checkpoint" -> checkpoint();
      default ->
          path.startsWith("/output/tile/")
              ? tile(path.substring("/output/".length()))
              : Response.text(404, "not found");
    };
  }

  private Response checkpoint() {
    byte[] checkpoint = output.checkpoint();
    return checkpoint == null
        ? Response.text(404, "no checkpoint yet")
        : new Response(200, TEXT, checkpoint);
  }

  private Response tile(String path) {
    TileId tile;
    try {
      tile = TileId.parse(path);
    } catch (IllegalArgumentException e) {
      return Response.text(404, "not a tile path");
    }
    byte[] data = output.tile(tile);
    return data == null
        ? Response.text(404, "tile not published")
        : new Response(200, BINARY, data);
  }

  private Response keys(@Nullable String rawQuery) {
    Map<String, String> query = parseQuery(rawQuery);
    if (query == null) {
      return Response.text(400, "malformed query");
    }
    String key = query.get("key");
    String prefix = query.get("prefix");
    if ((key == null) == (prefix == null)) {
      return Response.text(400, "give exactly one of key and prefix");
    }
    String target = key != null ? key : prefix;
    if (target == null || !CanonicalKey.isValid(target)) {
      return Response.text(400, "not a canonical key");
    }
    Current state = current;
    if (state == null) {
      return Response.text(503, "no index state published yet");
    }
    LookupMode mode = key != null ? LookupMode.KEY : LookupMode.PREFIX;
    if (mode == LookupMode.PREFIX && state.snapshot().tree().countPrefix(target) > maxPrefixKeys) {
      return Response.text(413, "more than " + maxPrefixKeys + " keys have this prefix");
    }
    return new Response(200, TEXT, state.snapshot().keysResponse(target, mode, state.tlogProof()));
  }

  private Response values(@Nullable String rawQuery) {
    Map<String, String> query = parseQuery(rawQuery);
    if (query == null) {
      return Response.text(400, "malformed query");
    }
    String key = query.get("key");
    if (key == null || !CanonicalKey.isValid(key)) {
      return Response.text(400, "key must be a canonical key");
    }
    String beforeText = query.get("before");
    long before;
    try {
      before = beforeText == null ? 0 : StrictDecimal.parseUnsigned(beforeText);
    } catch (MalformedEncodingException e) {
      before = 0;
    }
    if (before == 0) {
      return Response.text(400, "before must be a positive decimal");
    }
    Current state = current;
    if (state == null || Long.compareUnsigned(before, state.snapshot().state().inputSize()) > 0) {
      return Response.text(
          503, "entries before " + Long.toUnsignedString(before) + " are not indexed yet");
    }
    byte @Nullable [] body =
        before <= state.snapshot().state().from()
            ? null
            : state.snapshot().valuesResponse(key, before, pageSize);
    return body == null
        ? Response.text(404, "no occurrences of the key before " + before)
        : new Response(200, TEXT, body);
  }

  /**
   * Parses a raw query string, percent-decoding strictly: every {@code %} must start two hex
   * digits, and {@code +} is a plus sign, not a space.
   *
   * @return the parameters, or null if the query is malformed or repeats a parameter
   */
  static @Nullable Map<String, String> parseQuery(@Nullable String rawQuery) {
    Map<String, String> parameters = new HashMap<>();
    if (rawQuery == null || rawQuery.isEmpty()) {
      return parameters;
    }
    for (String part : rawQuery.split("&", -1)) {
      int equals = part.indexOf('=');
      String name = decode(equals < 0 ? part : part.substring(0, equals));
      String value = decode(equals < 0 ? "" : part.substring(equals + 1));
      if (name == null || value == null || parameters.put(name, value) != null) {
        return null;
      }
    }
    return parameters;
  }

  /** Percent-decodes to bytes, returned one char per byte; null if malformed. */
  private static @Nullable String decode(String encoded) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    for (int i = 0; i < encoded.length(); i++) {
      char c = encoded.charAt(i);
      if (c == '%') {
        if (i + 2 >= encoded.length()) {
          return null;
        }
        int high = hexDigit(encoded.charAt(i + 1));
        int low = hexDigit(encoded.charAt(i + 2));
        if (high < 0 || low < 0) {
          return null;
        }
        out.write(high << 4 | low);
        i += 2;
      } else if (c > 0x7e || c < 0x21) {
        return null;
      } else {
        out.write(c);
      }
    }
    return out.toString(StandardCharsets.ISO_8859_1);
  }

  /** An ASCII hex digit's value, or -1: unlike Character.digit, no other script's digits. */
  private static int hexDigit(char c) {
    if (c >= '0' && c <= '9') {
      return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
      return c - 'a' + 10;
    }
    if (c >= 'A' && c <= 'F') {
      return c - 'A' + 10;
    }
    return -1;
  }
}
