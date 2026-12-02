package com.blomict.vindex.client;

import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.MerkleTree;
import com.blomict.vindex.merkle.Rfc6962;
import com.blomict.vindex.note.SignatureType;
import com.blomict.vindex.note.VerifierKey;
import com.blomict.vindex.tiles.TileId;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** A log with a fresh Ed25519 key, whose entries are "{label}-{i}", for tests that fork it. */
final class SyntheticLog {

  static final String ORIGIN = "example.com/synthetic";

  private final KeyPair key;
  final VerifierKey verifierKey;

  SyntheticLog() {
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

  CheckpointPolicy policy() {
    return CheckpointPolicy.builder(ORIGIN).logKey(verifierKey).build();
  }

  static List<Hash> leaves(String label, long size) {
    List<Hash> leaves = new ArrayList<>();
    for (long i = 0; i < size; i++) {
      leaves.add(Rfc6962.leafHash((label + "-" + i).getBytes(StandardCharsets.UTF_8)));
    }
    return leaves;
  }

  /** The signed checkpoint for the first {@code size} entries labelled {@code label}. */
  byte[] signedCheckpoint(String label, long size) {
    Hash root = MerkleTree.of(leaves(label, size)).root();
    String text = ORIGIN + "\n" + size + "\n" + root + "\n";
    try {
      Signature signer = Signature.getInstance("Ed25519");
      signer.initSign(key.getPrivate());
      signer.update(text.getBytes(StandardCharsets.UTF_8));
      byte[] signature =
          ByteBuffer.allocate(4 + 64).putInt(verifierKey.keyId()).put(signer.sign()).array();
      String note =
          text + "\n— " + ORIGIN + " " + Base64.getEncoder().encodeToString(signature) + "\n";
      return note.getBytes(StandardCharsets.UTF_8);
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  /** The hash tiles of the tree, by path, as c2sp.org/tlog-tiles defines them. */
  static Map<String, byte[]> tiles(String label, long size) {
    Map<String, byte[]> tiles = new HashMap<>();
    List<Hash> level = leaves(label, size);
    for (int l = 0; !level.isEmpty(); l++) {
      List<Hash> next = new ArrayList<>();
      for (int t = 0; t * 256 < level.size(); t++) {
        List<Hash> hashes = level.subList(t * 256, Math.min(level.size(), t * 256 + 256));
        ByteBuffer data = ByteBuffer.allocate(hashes.size() * 32);
        hashes.forEach(h -> data.put(h.toBytes()));
        tiles.put(TileId.hashes(l, t, hashes.size()).path(), data.array());
        if (hashes.size() == 256) {
          next.add(MerkleTree.of(hashes).root());
        }
      }
      level = next;
    }
    return tiles;
  }

  /** Serves the log at {@code size} entries labelled {@code label}. */
  void serve(TestServer server, String label, long size) {
    server.files.clear();
    server.files.putAll(tiles(label, size));
    server.files.put("checkpoint", signedCheckpoint(label, size));
  }
}
