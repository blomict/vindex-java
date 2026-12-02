package com.blomict.vindex.indexer;

import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.Rfc6962;
import com.blomict.vindex.note.NoteSigner;
import com.blomict.vindex.tiles.TileId;
import java.io.ByteArrayOutputStream;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import org.jspecify.annotations.Nullable;

/**
 * The index's output log, a c2sp.org/tlog-tiles log of state entries kept in memory, with a
 * checkpoint signed after every append. It serves every tile and entry bundle, full or partial,
 * that a published checkpoint covers. Thread-safe.
 */
final class OutputLog {

  private static final int TILE_HEIGHT = 8;

  private final NoteSigner signer;
  private final MerkleLevels tree = new MerkleLevels();
  private final List<byte[]> entries = new ArrayList<>();
  private byte @Nullable [] checkpoint;

  OutputLog(NoteSigner signer) {
    this.signer = signer;
  }

  /** The checkpoint of the latest append, and the tlog-proof that its entry is the last one. */
  static final class Published {
    private final byte[] checkpoint;
    private final byte[] tlogProof;

    Published(byte[] checkpoint, byte[] tlogProof) {
      this.checkpoint = checkpoint;
      this.tlogProof = tlogProof;
    }

    byte[] checkpoint() {
      return checkpoint.clone();
    }

    byte[] tlogProof() {
      return tlogProof.clone();
    }
  }

  synchronized Published append(byte[] entry) {
    entries.add(entry.clone());
    tree.append(Rfc6962.leafHash(entry));
    long size = tree.size();
    byte[] signed =
        signer.sign(
            signer.verifierKey().name()
                + "\n"
                + size
                + "\n"
                + Base64.getEncoder().encodeToString(tree.root(size).toBytes())
                + "\n");
    checkpoint = signed;
    byte[] proof =
        IndexSnapshot.tlogProof(entry, tree.inclusionProof(size - 1, size), signed, size);
    return new Published(signed, proof);
  }

  synchronized long size() {
    return tree.size();
  }

  synchronized byte @Nullable [] checkpoint() {
    return checkpoint == null ? null : checkpoint.clone();
  }

  /** The tile's contents, or null if no published checkpoint covers it. */
  synchronized byte @Nullable [] tile(TileId tile) {
    long first = tile.index() * TileId.FULL_WIDTH;
    if (tile.isEntryBundle()) {
      if (first + tile.width() > entries.size()) {
        return null;
      }
      ByteArrayOutputStream out = new ByteArrayOutputStream();
      for (int i = 0; i < tile.width(); i++) {
        byte[] entry = entries.get((int) first + i);
        out.write(entry.length >>> 8);
        out.write(entry.length);
        out.writeBytes(entry);
      }
      return out.toByteArray();
    }
    int level = TILE_HEIGHT * tile.level();
    if (level >= 63 || first + tile.width() > tree.nodes(level)) {
      return null;
    }
    byte[] data = new byte[tile.width() * Hash.SIZE];
    for (int i = 0; i < tile.width(); i++) {
      System.arraycopy(tree.node(level, first + i).toBytes(), 0, data, i * Hash.SIZE, Hash.SIZE);
    }
    return data;
  }
}
