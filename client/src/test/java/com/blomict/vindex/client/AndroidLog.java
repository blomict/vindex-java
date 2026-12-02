package com.blomict.vindex.client;

import com.blomict.vindex.note.VerifierKey;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** The snapshot of the live Android Mainline Modules Transparency Log in test resources. */
final class AndroidLog {

  static final String ORIGIN = "android.transparency.goog/mainline/modules/2026/1";
  static final long SIZE = 1398;
  static final String ROOT = "QJE4Y85HWSVm3h0ET6t1hTvmEqT+zZ4D9fR6n5DsCbI=";

  static final List<String> FILES =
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

  private AndroidLog() {}

  static byte[] file(String path) {
    return TestServer.resource("android-2026-1/" + path);
  }

  static void serve(TestServer server) {
    FILES.forEach(path -> server.files.put(path, file(path)));
  }

  static VerifierKey logKey() {
    return keys("log").get(0);
  }

  /** The two witnesses: navigli (one Ed25519 key) and ring-any-bells (Ed25519 and ML-DSA-44). */
  static List<VerifierKey> witnessKeys() {
    return keys("witness");
  }

  static VerifierKey witnessKey(String name, int index) {
    return witnessKeys().stream().filter(k -> k.name().equals(name)).toList().get(index);
  }

  static CheckpointPolicy policy(int quorum) {
    CheckpointPolicy.Builder builder = CheckpointPolicy.builder(ORIGIN).logKey(logKey());
    witnessKeys().forEach(builder::witness);
    return builder.witnessQuorum(quorum).build();
  }

  private static List<VerifierKey> keys(String role) {
    List<VerifierKey> keys = new ArrayList<>();
    for (String line :
        new String(file("trusted-keys.txt"), StandardCharsets.UTF_8).lines().toList()) {
      if (line.startsWith(role + " ")) {
        keys.add(VerifierKey.parse(line.substring(role.length() + 1)));
      }
    }
    return keys;
  }
}
