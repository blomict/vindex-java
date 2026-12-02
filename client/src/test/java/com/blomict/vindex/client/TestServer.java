package com.blomict.vindex.client;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;
import java.util.zip.GZIPOutputStream;

/** A local HTTP server for a log under {@code /log/}, with hooks for misbehaviour. */
final class TestServer implements AutoCloseable {

  /** A custom response for one path. */
  @FunctionalInterface
  interface Responder {
    void respond(HttpExchange exchange) throws IOException;
  }

  final Map<String, byte[]> files = new ConcurrentHashMap<>();
  final Map<String, Responder> overrides = new ConcurrentHashMap<>();
  final List<HttpExchangeRecord> requests = Collections.synchronizedList(new ArrayList<>());
  volatile boolean gzipEntryBundles = true;
  private final HttpServer server;

  record HttpExchangeRecord(String path, String acceptEncoding, String userAgent) {}

  TestServer() throws IOException {
    server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
    server.createContext("/log/", this::handle);
    server.start();
  }

  URI prefix() {
    return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/log/");
  }

  List<String> paths() {
    synchronized (requests) {
      return requests.stream().map(HttpExchangeRecord::path).toList();
    }
  }

  private void handle(HttpExchange exchange) throws IOException {
    try (exchange) {
      String path = exchange.getRequestURI().getPath().substring("/log/".length());
      requests.add(
          new HttpExchangeRecord(
              path,
              String.valueOf(exchange.getRequestHeaders().getFirst("Accept-Encoding")),
              String.valueOf(exchange.getRequestHeaders().getFirst("User-Agent"))));
      Responder override = overrides.get(path);
      if (override != null) {
        override.respond(exchange);
        return;
      }
      byte[] body = files.get(path);
      if (body == null) {
        send(exchange, 404, new byte[0]);
      } else if (gzipEntryBundles && path.startsWith("tile/entries/")) {
        exchange.getResponseHeaders().set("Content-Encoding", "gzip");
        send(exchange, 200, gzip(body));
      } else {
        send(exchange, 200, body);
      }
    }
  }

  static void send(HttpExchange exchange, int status, byte[] body) throws IOException {
    exchange.sendResponseHeaders(status, body.length == 0 ? -1 : body.length);
    if (body.length > 0) {
      try (OutputStream out = exchange.getResponseBody()) {
        out.write(body);
      }
    }
  }

  static byte[] gzip(byte[] data) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    try (GZIPOutputStream gz = new GZIPOutputStream(out)) {
      gz.write(data);
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
    return out.toByteArray();
  }

  static byte[] resource(String name) {
    try (InputStream in =
        Objects.requireNonNull(TestServer.class.getResourceAsStream(name), name)) {
      return in.readAllBytes();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  @Override
  public void close() {
    server.stop(0);
  }
}
