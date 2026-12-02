package com.blomict.vindex.indexer;

import com.blomict.vindex.client.CheckpointPolicy;
import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.Rfc6962;
import com.blomict.vindex.note.Checkpoint;
import com.blomict.vindex.note.NoteSigner;
import com.blomict.vindex.tiles.TileId;
import com.blomict.vindex.tiles.TiledTree;
import java.io.ByteArrayOutputStream;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import org.jspecify.annotations.Nullable;

/**
 * The index's output log, a c2sp.org/tlog-tiles log of state entries, with a checkpoint signed
 * after every append. It serves every tile and entry bundle, full or partial, that a published
 * checkpoint covers. Thread-safe.
 *
 * <p>A persistent log also writes its tiles, entry bundles and checkpoint to a directory, in the
 * layout of a static tlog-tiles log, so any web server can serve it too. Tiles and bundles are
 * written before the checkpoint that covers them, each file atomically, so a crash never leaves a
 * checkpoint that its files do not prove.
 */
final class OutputLog {

  private static final int TILE_HEIGHT = 8;

  private final NoteSigner signer;
  private final @Nullable Path directory;
  private final MerkleLevels tree = new MerkleLevels();
  private final List<byte[]> entries = new ArrayList<>();
  private byte @Nullable [] checkpoint;

  /** Creates an empty log kept only in memory. */
  OutputLog(NoteSigner signer) {
    this(signer, null);
  }

  private OutputLog(NoteSigner signer, @Nullable Path directory) {
    this.signer = signer;
    this.directory = directory;
  }

  /**
   * Opens the log in a directory, creating it if it has no checkpoint yet. An existing log is read
   * back through its own tiles and verified against its checkpoint and the signer's key.
   *
   * @throws IOException if the directory cannot be read, or its log does not verify
   */
  static OutputLog open(NoteSigner signer, Path directory) throws IOException {
    OutputLog log = new OutputLog(signer, directory);
    Path checkpointFile = directory.resolve("checkpoint");
    if (!Files.exists(checkpointFile)) {
      Files.createDirectories(directory);
      return log;
    }
    byte[] signed = Files.readAllBytes(checkpointFile);
    Checkpoint checkpoint;
    try {
      checkpoint =
          CheckpointPolicy.builder(signer.verifierKey().name())
              .logKey(signer.verifierKey())
              .build()
              .verify(signed);
    } catch (RuntimeException e) {
      throw new IOException(
          "the output log checkpoint in " + directory + " does not verify with this key", e);
    }
    TiledTree tiles =
        TiledTree.of(
            checkpoint,
            tile -> {
              try {
                return Files.readAllBytes(directory.resolve(tile.path()));
              } catch (NoSuchFileException e) {
                throw new FileNotFoundException(tile.path());
              }
            });
    for (long bundle = 0; bundle * TileId.FULL_WIDTH < checkpoint.size(); bundle++) {
      for (byte[] entry : tiles.readEntries(bundle)) {
        log.entries.add(entry);
        log.tree.append(Rfc6962.leafHash(entry));
      }
    }
    log.checkpoint = signed;
    return log;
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

  /**
   * Appends an entry and signs a checkpoint for it.
   *
   * @throws IOException if a persistent log cannot write its files; the entry is then not
   *     published, and the log must be reopened
   */
  synchronized Published append(byte[] entry) throws IOException {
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
    if (directory != null) {
      persist(directory, signed);
    }
    checkpoint = signed;
    return latestLocked();
  }

  /** The last entry and the proof of it, or null for an empty log. */
  synchronized @Nullable Published latest() {
    return tree.size() == 0 ? null : latestLocked();
  }

  private Published latestLocked() {
    long size = tree.size();
    byte[] signed = checkpoint == null ? new byte[0] : checkpoint;
    return new Published(
        signed.clone(),
        IndexSnapshot.tlogProof(
            entries.get((int) size - 1), tree.inclusionProof(size - 1, size), signed, size));
  }

  synchronized byte @Nullable [] lastEntry() {
    return entries.isEmpty() ? null : entries.get(entries.size() - 1).clone();
  }

  synchronized long size() {
    return tree.size();
  }

  synchronized byte @Nullable [] checkpoint() {
    return checkpoint == null ? null : checkpoint.clone();
  }

  /** Writes the tiles and bundle the new size changed, then the checkpoint. */
  private void persist(Path directory, byte[] signed) throws IOException {
    long size = tree.size();
    List<TileId> changed = new ArrayList<>();
    changed.add(TileId.entries((size - 1) / TileId.FULL_WIDTH, width(size)));
    for (int level = 0; TILE_HEIGHT * level < 63; level++) {
      long nodes = tree.nodes(TILE_HEIGHT * level);
      if (nodes == 0) {
        break;
      }
      changed.add(TileId.hashes(level, (nodes - 1) / TileId.FULL_WIDTH, width(nodes)));
    }
    for (TileId tile : changed) {
      byte[] data = tile(tile);
      if (data != null) {
        write(directory.resolve(tile.path()), data);
      }
    }
    write(directory.resolve("checkpoint"), signed);
  }

  private static int width(long count) {
    return (int) ((count - 1) % TileId.FULL_WIDTH) + 1;
  }

  private static void write(Path file, byte[] data) throws IOException {
    Path parent = file.toAbsolutePath().getParent();
    Files.createDirectories(parent);
    Path temp = Files.createTempFile(parent, ".tmp-", "");
    try {
      Files.write(temp, data);
      try {
        Files.move(temp, file, StandardCopyOption.ATOMIC_MOVE, StandardCopyOption.REPLACE_EXISTING);
      } catch (AtomicMoveNotSupportedException e) {
        Files.move(temp, file, StandardCopyOption.REPLACE_EXISTING);
      }
    } finally {
      Files.deleteIfExists(temp);
    }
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
