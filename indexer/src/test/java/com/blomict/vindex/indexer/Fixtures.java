package com.blomict.vindex.indexer;

import com.blomict.vindex.client.CheckpointPolicy;
import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.MerkleTree;
import com.blomict.vindex.merkle.Rfc6962;
import com.blomict.vindex.note.VerifierKey;
import com.blomict.vindex.tiles.TiledTree;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** The logs and reference responses written by tools/auditgen. */
final class Fixtures {

  static final String INPUT_ORIGIN = "example.com/audit-input";
  static final String OUTPUT_ORIGIN = "example.com/audit-output";

  private Fixtures() {}

  static byte[] file(String path) {
    String name = "/com/blomict/vindex/auditor/" + path;
    try (InputStream in = Fixtures.class.getResourceAsStream(name)) {
      if (in == null) {
        throw new FileNotFoundException(name);
      }
      return in.readAllBytes();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  static String text(String path) {
    return new String(file(path), StandardCharsets.UTF_8);
  }

  static VerifierKey key(String role) {
    for (String line : text("keys.txt").lines().toList()) {
      if (line.startsWith(role + " ")) {
        return VerifierKey.parse(line.substring(role.length() + 1));
      }
    }
    throw new IllegalArgumentException(role);
  }

  static CheckpointPolicy outputPolicy() {
    return CheckpointPolicy.builder(OUTPUT_ORIGIN)
        .logKey(key("output-log"))
        .witness(key("witness"))
        .witnessQuorum(1)
        .build();
  }

  static TiledTree tree(String log, CheckpointPolicy policy) {
    return TiledTree.of(
        policy.verify(file("logs/" + log + "/checkpoint")),
        tile -> {
          try {
            return file("logs/" + log + "/" + tile.path());
          } catch (UncheckedIOException e) {
            throw e.getCause();
          }
        });
  }

  static List<byte[]> entries(TiledTree tree) throws IOException {
    List<byte[]> entries = new ArrayList<>();
    for (long bundle = 0; bundle * 256 < tree.checkpoint().size(); bundle++) {
      entries.addAll(tree.readEntries(bundle));
    }
    return entries;
  }

  /** The input log's entries. */
  static List<byte[]> inputEntries() throws IOException {
    CheckpointPolicy policy =
        CheckpointPolicy.builder(INPUT_ORIGIN).logKey(key("input-log")).build();
    return entries(tree("input", policy));
  }

  /** The input log's Merkle tree, for its root at any size. */
  static MerkleTree inputTree(List<byte[]> entries) {
    List<Hash> leaves = new ArrayList<>();
    entries.forEach(e -> leaves.add(Rfc6962.leafHash(e)));
    return MerkleTree.of(leaves);
  }
}
