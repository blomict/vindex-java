package com.blomict.vindex.tiles;

import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.MerkleTree;
import com.blomict.vindex.merkle.ProofVerifier;
import com.blomict.vindex.merkle.Rfc6962;
import com.blomict.vindex.merkle.Verification;
import com.blomict.vindex.note.Checkpoint;
import java.io.FileNotFoundException;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * The Merkle tree of a c2sp.org/tlog-tiles log at a verified checkpoint, read tile by tile.
 *
 * <p>Tiles come from an untrusted {@link TileReader}. Proofs are built from them following the
 * recursive definitions in RFC 9162 §2.1, and the {@code verify} methods and {@link
 * #readEntries(long)} then check everything against the checkpoint's root hash. A log that serves a
 * forged tile therefore cannot make a false inclusion or consistency claim pass: at worst, a proof
 * fails to verify.
 *
 * <p>Instances are immutable and safe to share between threads if the reader is. Tiles are cached
 * only for the duration of one call; wrap the reader to cache across calls.
 */
public final class TiledTree {

  private final Checkpoint checkpoint;
  private final TileReader reader;

  private TiledTree(Checkpoint checkpoint, TileReader reader) {
    this.checkpoint = checkpoint;
    this.reader = reader;
  }

  /**
   * Creates a view of the log's tree at a checkpoint.
   *
   * <p>Requiring a {@link Checkpoint}, which only exists for verified notes, enforces the spec's
   * rule that clients must not fetch partial tiles for tree sizes no checkpoint has vouched for.
   *
   * @param checkpoint the verified checkpoint
   * @param reader the source of tiles
   * @return the tree
   */
  public static TiledTree of(Checkpoint checkpoint, TileReader reader) {
    return new TiledTree(checkpoint, reader);
  }

  /**
   * Returns the checkpoint this tree is anchored to.
   *
   * @return the checkpoint
   */
  public Checkpoint checkpoint() {
    return checkpoint;
  }

  /**
   * Verifies that {@code entry} is the log entry at {@code index}.
   *
   * @param index the entry index
   * @param entry the entry bytes, which are hashed as an RFC 6962 leaf
   * @return {@link Verification.Valid} or {@link Verification.Invalid} with the reason
   * @throws IOException if a tile cannot be read or is malformed
   */
  public Verification verifyInclusion(long index, byte[] entry) throws IOException {
    long size = checkpoint.size();
    List<Hash> proof = index >= 0 && index < size ? inclusionProof(index) : List.of();
    return ProofVerifier.verifyInclusion(
        Rfc6962.leafHash(entry), index, size, proof, checkpoint.rootHash());
  }

  /**
   * Verifies that an earlier checkpoint of the same log is consistent with this one: that the log
   * only appended entries since then and rewrote nothing.
   *
   * @param older the earlier verified checkpoint
   * @return {@link Verification.Valid} or {@link Verification.Invalid} with the reason
   * @throws IllegalArgumentException if the checkpoints have different origins
   * @throws IOException if a tile cannot be read or is malformed
   */
  public Verification verifyConsistency(Checkpoint older) throws IOException {
    if (!older.origin().equals(checkpoint.origin())) {
      throw new IllegalArgumentException("checkpoints are from different logs");
    }
    long oldSize = older.size();
    long size = checkpoint.size();
    List<Hash> proof = oldSize <= size ? consistencyProof(oldSize) : List.of();
    return ProofVerifier.verifyConsistency(
        oldSize, size, proof, older.rootHash(), checkpoint.rootHash());
  }

  /**
   * Reads an entry bundle and verifies every entry in it against the checkpoint.
   *
   * <p>If a partial bundle is no longer served, the full bundle is read instead, as the spec
   * allows.
   *
   * @param bundleIndex the bundle index; bundle {@code n} holds entries {@code 256n} onward
   * @return the entries in order, at most 256
   * @throws IndexOutOfBoundsException if the tree has no such bundle
   * @throws InvalidTileException if the bundle is malformed or does not match the checkpoint
   * @throws IOException if a tile or bundle cannot be read
   */
  public List<byte[]> readEntries(long bundleIndex) throws IOException {
    long size = checkpoint.size();
    long bundles = size / TileId.FULL_WIDTH + (size % TileId.FULL_WIDTH == 0 ? 0 : 1);
    if (bundleIndex < 0 || bundleIndex >= bundles) {
      throw new IndexOutOfBoundsException(
          "bundle " + bundleIndex + " not in a tree of size " + size);
    }
    long start = bundleIndex * TileId.FULL_WIDTH;
    int width = (int) Math.min(TileId.FULL_WIDTH, size - start);
    Session session = new Session();
    List<byte[]> entries = session.readBundle(TileId.entries(bundleIndex, width));
    List<Hash> leaves = entries.stream().map(Rfc6962::leafHash).toList();
    // The bundle's range is a node of the tree, so each entry's proof is its path inside the
    // bundle followed by the bundle's path to the root, which is shared.
    MerkleTree bundle = MerkleTree.of(leaves);
    List<Hash> outer = new ArrayList<>();
    session.path(start, start + width, 0, size, outer);
    for (int j = 0; j < width; j++) {
      List<Hash> proof = new ArrayList<>(bundle.inclusionProof(j));
      proof.addAll(outer);
      Verification verification =
          ProofVerifier.verifyInclusion(
              leaves.get(j), start + j, size, proof, checkpoint.rootHash());
      if (!verification.isValid()) {
        throw new InvalidTileException(
            "entry bundle "
                + TileId.entries(bundleIndex, width)
                + " does not match the checkpoint");
      }
    }
    return List.copyOf(entries);
  }

  /**
   * Builds the inclusion proof PATH(index, D[0:size]) from tiles, without verifying it.
   *
   * @param index the entry index
   * @return the audit path, from the leaf's sibling upward
   * @throws IndexOutOfBoundsException if {@code index} is not in the tree
   * @throws IOException if a tile cannot be read or is malformed
   */
  public List<Hash> inclusionProof(long index) throws IOException {
    long size = checkpoint.size();
    if (index < 0 || index >= size) {
      throw new IndexOutOfBoundsException("index " + index + " not in a tree of size " + size);
    }
    List<Hash> proof = new ArrayList<>();
    new Session().path(index, index + 1, 0, size, proof);
    return List.copyOf(proof);
  }

  /**
   * Builds the consistency proof PROOF(oldSize, D[0:size]) from tiles, without verifying it.
   *
   * @param oldSize the size of the earlier tree
   * @return the proof; empty if {@code oldSize} is 0 or the checkpoint's size
   * @throws IndexOutOfBoundsException if {@code oldSize} is negative or larger than the tree
   * @throws IOException if a tile cannot be read or is malformed
   */
  public List<Hash> consistencyProof(long oldSize) throws IOException {
    long size = checkpoint.size();
    if (oldSize < 0 || oldSize > size) {
      throw new IndexOutOfBoundsException("size " + oldSize + " not in a tree of size " + size);
    }
    if (oldSize == 0 || oldSize == size) {
      return List.of();
    }
    List<Hash> proof = new ArrayList<>();
    new Session().subproof(oldSize, 0, size, true, proof);
    return List.copyOf(proof);
  }

  /** Computes the root hash from tiles, without comparing it to the checkpoint. */
  Hash computeRoot() throws IOException {
    long size = checkpoint.size();
    return size == 0 ? Rfc6962.EMPTY_ROOT : new Session().hash(0, size);
  }

  /** One operation's tile reads, cached so each tile is fetched at most once. */
  private final class Session {

    private final Map<TileId, byte[]> tiles = new HashMap<>();

    /** MTH(D[from:to]) for a non-empty range, following RFC 9162 §2.1.1. */
    Hash hash(long from, long to) throws IOException {
      long n = to - from;
      // Within the RFC recursion, a range whose size is a power of two is always aligned to it;
      // the alignment check keeps this correct for any range.
      if (Long.bitCount(n) == 1 && from % n == 0) {
        int height = Long.numberOfTrailingZeros(n);
        return perfectSubtree(height, from >>> height);
      }
      long k = Long.highestOneBit(n - 1);
      return Rfc6962.nodeHash(hash(from, from + k), hash(from + k, to));
    }

    /**
     * Appends the path from the node D[nodeFrom:nodeTo] up to D[from:to], as in PATH: inner
     * siblings first. For a single leaf, this is the leaf's inclusion proof.
     *
     * <p>Leaves and entry bundles are always nodes of the RFC 6962 recursion: full bundles are
     * aligned perfect subtrees, and a partial bundle is the rightmost node of the last split.
     */
    void path(long nodeFrom, long nodeTo, long from, long to, List<Hash> out) throws IOException {
      if (from == nodeFrom && to == nodeTo) {
        return;
      }
      long k = Long.highestOneBit(to - from - 1);
      if (nodeFrom < from + k) {
        path(nodeFrom, nodeTo, from, from + k, out);
        out.add(hash(from + k, to));
      } else {
        path(nodeFrom, nodeTo, from + k, to, out);
        out.add(hash(from, from + k));
      }
    }

    /** SUBPROOF(m, D[from:to], b) from RFC 9162 §2.1.4.1. */
    void subproof(long m, long from, long to, boolean b, List<Hash> out) throws IOException {
      long n = to - from;
      if (m == n) {
        if (!b) {
          out.add(hash(from, to));
        }
        return;
      }
      long k = Long.highestOneBit(n - 1);
      if (m <= k) {
        subproof(m, from, from + k, b, out);
        out.add(hash(from + k, to));
      } else {
        subproof(m - k, from + k, to, false, out);
        out.add(hash(from, from + k));
      }
    }

    /**
     * The hash of the perfect subtree of the given height at the given index, from one tile.
     *
     * <p>A level-L tile holds hashes of perfect subtrees of height 8L. A subtree of height 8L + r
     * is the root of 2^r consecutive hashes in one tile, combined pairwise r times.
     */
    private Hash perfectSubtree(int height, long index) throws IOException {
      int level = height / 8;
      int levels = height % 8;
      long first = index << levels;
      long tileIndex = first / TileId.FULL_WIDTH;
      int offset = (int) (first % TileId.FULL_WIDTH);
      long hashesAtLevel = checkpoint.size() >>> (8 * level);
      int width = (int) Math.min(TileId.FULL_WIDTH, hashesAtLevel - tileIndex * TileId.FULL_WIDTH);
      byte[] tile = readHashTile(TileId.hashes(level, tileIndex, width));
      Hash[] hashes = new Hash[1 << levels];
      for (int i = 0; i < hashes.length; i++) {
        int start = (offset + i) * TileId.HASH_SIZE;
        hashes[i] = Hash.of(Arrays.copyOfRange(tile, start, start + TileId.HASH_SIZE));
      }
      for (int count = hashes.length; count > 1; count /= 2) {
        for (int i = 0; i < count / 2; i++) {
          hashes[i] = Rfc6962.nodeHash(hashes[2 * i], hashes[2 * i + 1]);
        }
      }
      return hashes[0];
    }

    private byte[] readHashTile(TileId tile) throws IOException {
      byte[] cached = tiles.get(tile);
      if (cached != null) {
        return cached;
      }
      int expected = tile.width() * TileId.HASH_SIZE;
      byte[] data;
      try {
        data = reader.read(tile);
      } catch (FileNotFoundException e) {
        if (!tile.isPartial()) {
          throw e;
        }
        // A partial tile may be deleted once the full tile exists; its prefix is the same.
        byte[] full = reader.read(tile.full());
        checkLength(tile.full(), full, TileId.FULL_WIDTH * TileId.HASH_SIZE);
        data = Arrays.copyOf(full, expected);
      }
      checkLength(tile, data, expected);
      tiles.put(tile, data);
      return data;
    }

    List<byte[]> readBundle(TileId bundle) throws IOException {
      try {
        return EntryBundle.decode(reader.read(bundle), bundle.width());
      } catch (FileNotFoundException e) {
        if (!bundle.isPartial()) {
          throw e;
        }
        List<byte[]> full = EntryBundle.decode(reader.read(bundle.full()), TileId.FULL_WIDTH);
        return full.subList(0, bundle.width());
      }
    }

    private static void checkLength(TileId tile, byte[] data, int expected)
        throws InvalidTileException {
      if (data.length != expected) {
        throw new InvalidTileException(
            "tile " + tile + " has " + data.length + " bytes, expected " + expected);
      }
    }
  }
}
