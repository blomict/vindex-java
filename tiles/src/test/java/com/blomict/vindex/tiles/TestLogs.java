package com.blomict.vindex.tiles;

import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.MerkleTree;
import com.blomict.vindex.merkle.Rfc6962;
import com.blomict.vindex.note.Checkpoint;
import com.blomict.vindex.note.NoteVerifier;
import com.blomict.vindex.note.SignatureType;
import com.blomict.vindex.note.SignedNote;
import com.blomict.vindex.note.VerifierKey;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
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
import java.util.Objects;

/** Test logs: tiles built straight from the spec's definition, and signed checkpoints. */
final class TestLogs {

  private TestLogs() {}

  static byte[] entry(long i) {
    return ("leaf-" + i).getBytes(StandardCharsets.UTF_8);
  }

  static List<Hash> leafHashes(long size) {
    List<Hash> leaves = new ArrayList<>();
    for (long i = 0; i < size; i++) {
      leaves.add(Rfc6962.leafHash(entry(i)));
    }
    return leaves;
  }

  /**
   * Every tile and entry bundle of a tree of {@code leaves.size()} entries, by path, built from the
   * definition in c2sp.org/tlog-tiles: the hashes at level l + 1 are the roots of full tiles at
   * level l, and the last tile of each level is partial.
   */
  static Map<String, byte[]> tiles(long size) {
    Map<String, byte[]> tiles = new HashMap<>();
    List<Hash> level = leafHashes(size);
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
    for (long t = 0; t * 256 < size; t++) {
      int width = (int) Math.min(256, size - t * 256);
      ByteBuffer bundle = ByteBuffer.allocate(width * (2 + 12));
      for (long i = t * 256; i < t * 256 + width; i++) {
        byte[] e = entry(i);
        bundle.putShort((short) e.length).put(e);
      }
      tiles.put(TileId.entries(t, width).path(), Arrays.copyOf(bundle.array(), bundle.position()));
    }
    return tiles;
  }

  /** A reader over a map of tiles that records every read. */
  static final class MapReader implements TileReader {
    final Map<String, byte[]> tiles;
    final List<String> reads = new ArrayList<>();

    MapReader(Map<String, byte[]> tiles) {
      this.tiles = tiles;
    }

    @Override
    public byte[] read(TileId tile) throws IOException {
      reads.add(tile.path());
      byte[] data = tiles.get(tile.path());
      if (data == null) {
        throw new FileNotFoundException(tile.path());
      }
      return data.clone();
    }
  }

  /** A checkpoint for the given tree, signed by a fresh Ed25519 key and verified. */
  static Checkpoint checkpoint(String origin, long size, Hash root) {
    try {
      KeyPair pair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
      byte[] spki = pair.getPublic().getEncoded();
      VerifierKey key =
          VerifierKey.of(
              origin,
              SignatureType.ED25519,
              Arrays.copyOfRange(spki, spki.length - 32, spki.length));
      String text = origin + "\n" + size + "\n" + root + "\n";
      Signature signer = Signature.getInstance("Ed25519");
      signer.initSign(pair.getPrivate());
      signer.update(text.getBytes(StandardCharsets.UTF_8));
      byte[] signature = ByteBuffer.allocate(4 + 64).putInt(key.keyId()).put(signer.sign()).array();
      String note =
          text + "\n— " + origin + " " + Base64.getEncoder().encodeToString(signature) + "\n";
      return Checkpoint.from(
          NoteVerifier.of(List.of(key))
              .verify(SignedNote.parse(note.getBytes(StandardCharsets.UTF_8))));
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  static Checkpoint checkpoint(long size) {
    return checkpoint("example.com/log", size, MerkleTree.of(leafHashes(size)).root());
  }

  static List<String> resourceLines(String name) {
    try (InputStream in = Objects.requireNonNull(TestLogs.class.getResourceAsStream(name), name)) {
      return new String(in.readAllBytes(), StandardCharsets.UTF_8).lines().toList();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }
}
