package com.blomict.vindex.cli;

import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.MerkleTree;
import com.blomict.vindex.merkle.Rfc6962;
import com.blomict.vindex.note.SignatureType;
import com.blomict.vindex.note.VerifierKey;
import com.blomict.vindex.tiles.TileId;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URISyntaxException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.stream.Stream;

/** A log served over local HTTP: either the Android snapshot or a synthetic signed log. */
final class LocalLog implements AutoCloseable {

  static final String ORIGIN = "example.com/local";

  static final List<String> ANDROID_FILES =
      List.of(
          "checkpoint",
          "tile/0/000",
          "tile/0/001",
          "tile/0/002",
          "tile/0/003",
          "tile/0/004",
          "tile/0/005.p/118",
          "tile/1/000.p/5",
          "tile/entries/000",
          "tile/entries/005.p/118");

  final Map<String, byte[]> files = new ConcurrentHashMap<>();
  private final HttpServer server;
  private final KeyPair key;
  final VerifierKey verifierKey;

  LocalLog() throws IOException {
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/log/", this::handle);
    server.start();
    try {
      key = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
    byte[] spki = key.getPublic().getEncoded();
    verifierKey =
        VerifierKey.of(
            ORIGIN, SignatureType.ED25519, Arrays.copyOfRange(spki, spki.length - 32, spki.length));
  }

  String url() {
    return "http://127.0.0.1:" + server.getAddress().getPort() + "/log/";
  }

  void serveAndroidSnapshot() {
    files.clear();
    for (String path : ANDROID_FILES) {
      files.put(path, resource("/com/blomict/vindex/client/android-2026-1/" + path));
    }
  }

  /** Serves every file under a test resource directory, such as a log written by a generator. */
  void serveResources(String directory) {
    files.clear();
    try {
      Path root = Path.of(Objects.requireNonNull(LocalLog.class.getResource(directory)).toURI());
      try (Stream<Path> paths = Files.walk(root)) {
        for (Path path : paths.filter(Files::isRegularFile).toList()) {
          files.put(root.relativize(path).toString().replace('\\', '/'), Files.readAllBytes(path));
        }
      }
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    } catch (URISyntaxException e) {
      throw new IllegalStateException(e);
    }
  }

  /** Serves a log of {@code size} entries "{label}-{i}", signed by this log's key. */
  void serveSynthetic(String label, long size) {
    files.clear();
    List<Hash> leaves = new ArrayList<>();
    for (long i = 0; i < size; i++) {
      leaves.add(Rfc6962.leafHash(entry(label, i)));
    }
    List<Hash> level = leaves;
    for (int l = 0; !level.isEmpty(); l++) {
      List<Hash> next = new ArrayList<>();
      for (int t = 0; t * 256 < level.size(); t++) {
        List<Hash> hashes = level.subList(t * 256, Math.min(level.size(), t * 256 + 256));
        ByteBuffer data = ByteBuffer.allocate(hashes.size() * 32);
        hashes.forEach(h -> data.put(h.toBytes()));
        files.put(TileId.hashes(l, t, hashes.size()).path(), data.array());
        if (hashes.size() == 256) {
          next.add(MerkleTree.of(hashes).root());
        }
      }
      level = next;
    }
    for (long t = 0; t * 256 < size; t++) {
      int width = (int) Math.min(256, size - t * 256);
      ByteBuffer bundle = ByteBuffer.allocate(width * 64);
      for (long i = t * 256; i < t * 256 + width; i++) {
        byte[] e = entry(label, i);
        bundle.putShort((short) e.length).put(e);
      }
      files.put(TileId.entries(t, width).path(), Arrays.copyOf(bundle.array(), bundle.position()));
    }
    files.put(
        "checkpoint", sign(ORIGIN + "\n" + size + "\n" + MerkleTree.of(leaves).root() + "\n"));
  }

  static byte[] entry(String label, long i) {
    return (label + "-" + i).getBytes(StandardCharsets.UTF_8);
  }

  byte[] sign(String text) {
    try {
      Signature signer = Signature.getInstance("Ed25519");
      signer.initSign(key.getPrivate());
      signer.update(text.getBytes(StandardCharsets.UTF_8));
      byte[] signature =
          ByteBuffer.allocate(4 + 64).putInt(verifierKey.keyId()).put(signer.sign()).array();
      return (text + "\n— " + ORIGIN + " " + Base64.getEncoder().encodeToString(signature) + "\n")
          .getBytes(StandardCharsets.UTF_8);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  static byte[] resource(String name) {
    try (InputStream in = Objects.requireNonNull(LocalLog.class.getResourceAsStream(name), name)) {
      return in.readAllBytes();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  private void handle(HttpExchange exchange) throws IOException {
    try (exchange) {
      byte[] body = files.get(exchange.getRequestURI().getPath().substring("/log/".length()));
      if (body == null) {
        exchange.sendResponseHeaders(404, -1);
        return;
      }
      exchange.sendResponseHeaders(200, body.length);
      try (OutputStream out = exchange.getResponseBody()) {
        out.write(body);
      }
    }
  }

  @Override
  public void close() {
    server.stop(0);
  }
}
