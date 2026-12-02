package com.blomict.vindex.indexer;

import com.blomict.vindex.index.IndexState;
import com.blomict.vindex.index.KeyMatch;
import com.blomict.vindex.index.KeysProof;
import com.blomict.vindex.index.LookupMode;
import com.blomict.vindex.index.PrefixTree;
import com.blomict.vindex.merkle.Hash;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.jspecify.annotations.Nullable;

/**
 * One published index state, answering lookups against it in the c2sp.org/tlog-vindex response
 * formats. Safe to use from any number of threads.
 */
public final class IndexSnapshot {

  private static final Base64.Encoder BASE64 = Base64.getEncoder();

  private final IndexState state;
  private final byte[] stateEntry;
  private final PrefixTree tree;
  private final Map<String, KeyOccurrences> occurrences;

  IndexSnapshot(
      IndexState state,
      byte[] stateEntry,
      PrefixTree tree,
      Map<String, KeyOccurrences> occurrences) {
    this.state = state;
    this.stateEntry = stateEntry;
    this.tree = tree;
    this.occurrences = occurrences;
  }

  /**
   * Returns the state.
   *
   * @return the state
   */
  public IndexState state() {
    return state;
  }

  /**
   * Returns the state entry to append to the output log.
   *
   * @return a copy of the {@code c2sp.org/tlog-vindex-state@v1} entry
   */
  public byte[] stateEntry() {
    return stateEntry.clone();
  }

  /**
   * Returns the state's prefix tree.
   *
   * @return the tree
   */
  public PrefixTree tree() {
    return tree;
  }

  /**
   * Builds a keys response.
   *
   * @param target a canonical key or prefix
   * @param mode whether {@code target} is a key or a prefix
   * @param tlogProof the {@code c2sp.org/tlog-proof@v1} that this state is the latest entry of the
   *     output log
   * @return the response body
   * @throws IllegalArgumentException if {@code target} is not canonical
   */
  public byte[] keysResponse(String target, LookupMode mode, byte[] tlogProof) {
    KeysProof proof = mode == LookupMode.KEY ? tree.proveKey(target) : tree.provePrefix(target);
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    byte[] proofBytes = proof.proof();
    ascii(
        out,
        "c2sp.org/tlog-vindex-keys@v1\nproof"
            + (proofBytes.length == 0 ? "" : " " + BASE64.encodeToString(proofBytes))
            + "\n");
    for (KeyMatch match : proof.matches()) {
      ascii(out, match.key() + " " + BASE64.encodeToString(match.valueRoot().toBytes()) + "\n");
    }
    ascii(out, "\n");
    out.writeBytes(tlogProof);
    return out.toByteArray();
  }

  /**
   * Builds a values response: the newest page of a key's occurrences before a cursor, and the
   * compact range of the older ones.
   *
   * @param key a canonical key
   * @param before the exclusive upper bound, from {@code from + 1} to the state's input size
   * @param pageSize the most entry indices to return
   * @return the response body, or null if the key has no occurrences before {@code before}
   * @throws IllegalArgumentException if {@code before} is out of range or {@code pageSize} is not
   *     positive
   */
  public byte @Nullable [] valuesResponse(String key, long before, int pageSize) {
    if (before <= state.from() || before > state.inputSize()) {
      throw new IllegalArgumentException("before is outside the indexed range");
    }
    if (pageSize < 1) {
      throw new IllegalArgumentException("the page size must be positive");
    }
    KeyOccurrences keyOccurrences = occurrences.get(key);
    if (keyOccurrences == null) {
      return null;
    }
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    // One lock for the whole page, so that it reads one consistent prefix of the value log.
    synchronized (keyOccurrences) {
      int older = keyOccurrences.countBefore(before);
      if (older == 0) {
        return null;
      }
      int preceding = Math.max(0, older - pageSize);
      ascii(out, "c2sp.org/tlog-vindex-values@v1\npreceding " + preceding + "\n");
      List<Hash> range = keyOccurrences.compactRange(preceding);
      for (Hash hash : range) {
        ascii(out, BASE64.encodeToString(hash.toBytes()) + "\n");
      }
      ascii(out, "\n");
      for (int i = preceding; i < older; i++) {
        ascii(out, keyOccurrences.get(i) + "\n");
      }
    }
    return out.toByteArray();
  }

  /**
   * Builds the {@code c2sp.org/tlog-proof@v1} that a state entry is the latest entry of the output
   * log.
   *
   * @param stateEntry the state entry
   * @param inclusionProof the entry's inclusion proof at the checkpoint
   * @param signedCheckpoint the output log checkpoint, with its signatures, that has the entry last
   * @param outputSize the checkpoint's size
   * @return the proof
   */
  public static byte[] tlogProof(
      byte[] stateEntry, List<Hash> inclusionProof, byte[] signedCheckpoint, long outputSize) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    ascii(
        out,
        "c2sp.org/tlog-proof@v1\nextra "
            + BASE64.encodeToString(stateEntry)
            + "\nindex "
            + (outputSize - 1)
            + "\n");
    for (Hash hash : inclusionProof) {
      ascii(out, BASE64.encodeToString(hash.toBytes()) + "\n");
    }
    ascii(out, "\n");
    out.writeBytes(signedCheckpoint);
    return out.toByteArray();
  }

  private static void ascii(ByteArrayOutputStream out, String text) {
    out.writeBytes(text.getBytes(StandardCharsets.US_ASCII));
  }
}
