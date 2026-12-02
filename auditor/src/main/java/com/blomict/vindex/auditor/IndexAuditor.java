package com.blomict.vindex.auditor;

import com.blomict.vindex.auditor.AuditException.Reason;
import com.blomict.vindex.index.CanonicalKey;
import com.blomict.vindex.index.IndexState;
import com.blomict.vindex.index.IndexVerificationException;
import com.blomict.vindex.index.PrefixTree;
import com.blomict.vindex.index.ValueLog;
import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.ProofVerifier;
import com.blomict.vindex.merkle.Verification;
import com.blomict.vindex.note.Checkpoint;
import com.blomict.vindex.tiles.TileId;
import com.blomict.vindex.tiles.TiledTree;
import java.io.IOException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.function.Consumer;
import org.jspecify.annotations.Nullable;

/**
 * Audits a verifiable index (c2sp.org/tlog-vindex) by replaying its input log.
 *
 * <p>For each state in the output log, in order, the auditor checks the state's input origin and
 * start index, that its input size never decreases, and that its input root is the input log's root
 * at that size. It then maps the new input log entries with its own {@link MapFunction}, appends
 * their indices to its own value logs, and checks that the root of its own prefix tree is the
 * state's {@code mpt-root}. Both logs' entries are verified against their checkpoints as they are
 * read.
 *
 * <p>Auditing is incremental: call {@link #audit} again with newer checkpoints to continue where
 * the last call stopped. The auditor keeps one value log compact range per key and rehashes the
 * prefix tree for each state, which takes time linear in the number of keys. Not thread-safe.
 */
public final class IndexAuditor {

  private final String inputOrigin;
  private final long from;
  private final MapFunction mapFunction;

  private final Map<String, ValueLog> valueLogs = new HashMap<>();
  private final TreeMap<String, Hash> valueRoots = new TreeMap<>();
  private long auditedStates;
  private long inputSize;
  private Hash mptRoot = PrefixTree.EMPTY_ROOT;
  private @Nullable Checkpoint outputCheckpoint;
  private @Nullable Checkpoint inputCheckpoint;

  private IndexAuditor(String inputOrigin, long from, MapFunction mapFunction) {
    this.inputOrigin = inputOrigin;
    this.from = from;
    this.mapFunction = mapFunction;
    this.inputSize = from;
  }

  /**
   * Creates an auditor for an index that has published no states yet.
   *
   * @param inputOrigin the input log's checkpoint origin
   * @param from the index's start index: the first input log entry it covers
   * @param mapFunction an independent implementation of the index's mapping function
   * @return the auditor
   * @throws IllegalArgumentException if {@code from} is negative
   */
  public static IndexAuditor create(String inputOrigin, long from, MapFunction mapFunction) {
    if (from < 0) {
      throw new IllegalArgumentException("the start index must not be negative");
    }
    return new IndexAuditor(inputOrigin, from, mapFunction);
  }

  /**
   * Returns how many output log entries have been audited and accepted.
   *
   * @return the number of states
   */
  public long auditedStates() {
    return auditedStates;
  }

  /**
   * Returns the input log size of the last accepted state, or the start index before any.
   *
   * @return the input size
   */
  public long inputSize() {
    return inputSize;
  }

  /**
   * Returns the prefix tree root of the last accepted state.
   *
   * @return the root
   */
  public Hash mptRoot() {
    return mptRoot;
  }

  /**
   * Returns the number of distinct keys in the last accepted state.
   *
   * @return the number of keys
   */
  public int keyCount() {
    return valueRoots.size();
  }

  /**
   * Audits the states the output log has gained since the last call.
   *
   * <p>Auditing stops early, without an error, at a state whose input size is beyond the input
   * checkpoint: audit again with a newer input checkpoint to continue. Whenever this method throws,
   * the auditor stays at the last state it accepted.
   *
   * @param output the output log at a checkpoint verified under the output log's policy
   * @param input the input log at a checkpoint verified under the input log's policy
   * @return the number of states accepted by this call
   * @throws IllegalArgumentException if {@code input} is not the index's input log, or {@code
   *     output} is a different log from the one audited before
   * @throws AuditException if a state is false or a log forked
   * @throws IllegalStateException if the mapping function returns a key that is not canonical
   * @throws IOException if a tile or entry bundle cannot be read, or does not match its checkpoint
   */
  public long audit(TiledTree output, TiledTree input) throws IOException {
    return audit(output, input, state -> {});
  }

  /**
   * Audits the states the output log has gained since the last call, reporting each accepted state
   * as soon as it is accepted.
   *
   * @param output the output log at a checkpoint verified under the output log's policy
   * @param input the input log at a checkpoint verified under the input log's policy
   * @param accepted called with each state this call accepts, in order
   * @return the number of states accepted by this call
   * @throws IllegalArgumentException if {@code input} is not the index's input log, or {@code
   *     output} is a different log from the one audited before
   * @throws AuditException if a state is false or a log forked
   * @throws IllegalStateException if the mapping function returns a key that is not canonical
   * @throws IOException if a tile or entry bundle cannot be read, or does not match its checkpoint
   * @see #audit(TiledTree, TiledTree)
   */
  public long audit(TiledTree output, TiledTree input, Consumer<? super AuditedState> accepted)
      throws IOException {
    if (!input.checkpoint().origin().equals(inputOrigin)) {
      throw new IllegalArgumentException("input checkpoint is not for the index's input log");
    }
    checkConsistent(output, outputCheckpoint, Reason.OUTPUT_LOG_FORKED, "output");
    checkConsistent(input, inputCheckpoint, Reason.INPUT_LOG_FORKED, "input");
    outputCheckpoint = output.checkpoint();
    inputCheckpoint = input.checkpoint();

    Entries states = new Entries(output);
    Entries inputEntries = new Entries(input);
    long count = 0;
    while (auditedStates < output.checkpoint().size()) {
      IndexState state = auditState(auditedStates, states.get(auditedStates), input, inputEntries);
      if (state == null) {
        break;
      }
      accepted.accept(new AuditedState(auditedStates, state, valueRoots.size()));
      auditedStates++;
      count++;
    }
    return count;
  }

  private void checkConsistent(
      TiledTree tree, @Nullable Checkpoint previous, Reason reason, String log) throws IOException {
    if (previous == null) {
      return;
    }
    if (!tree.checkpoint().origin().equals(previous.origin())) {
      throw new IllegalArgumentException(log + " checkpoint is for a different log than before");
    }
    if (tree.verifyConsistency(previous) instanceof Verification.Invalid invalid) {
      throw new AuditException(
          reason,
          auditedStates,
          log
              + " log (size "
              + tree.checkpoint().size()
              + ") is inconsistent with the checkpoint audited before (size "
              + previous.size()
              + "): "
              + invalid.reason());
    }
  }

  /**
   * Audits one state entry, accepting it if it is true.
   *
   * @return the accepted state, or null, leaving the auditor unchanged, if the state is beyond the
   *     input checkpoint
   */
  @Nullable IndexState auditState(long index, byte[] entry, TiledTree input, Entries inputEntries)
      throws IOException {
    IndexState state;
    try {
      state = IndexState.parse(entry);
    } catch (IndexVerificationException e) {
      throw new AuditException(
          Reason.MALFORMED_STATE, index, e.getMessage() + " in state " + index, e);
    }
    if (!state.inputOrigin().equals(inputOrigin)) {
      throw new AuditException(
          Reason.INPUT_ORIGIN_MISMATCH, index, "state " + index + " is over a different input log");
    }
    if (state.from() != from) {
      throw new AuditException(
          Reason.START_MISMATCH,
          index,
          "state " + index + " starts at entry " + state.from() + ", not " + from);
    }
    if (state.inputSize() < inputSize) {
      throw new AuditException(
          Reason.INPUT_SIZE_DECREASED,
          index,
          "state "
              + index
              + " covers "
              + state.inputSize()
              + " input entries, down from "
              + inputSize);
    }
    Checkpoint latest = input.checkpoint();
    if (state.inputSize() > latest.size()) {
      return null;
    }
    List<Hash> proof = input.consistencyProof(state.inputSize());
    Verification consistency =
        ProofVerifier.verifyConsistency(
            state.inputSize(), latest.size(), proof, state.inputRoot(), latest.rootHash());
    if (consistency instanceof Verification.Invalid invalid) {
      throw new AuditException(
          Reason.INPUT_ROOT_MISMATCH,
          index,
          "state "
              + index
              + " commits to an input root at size "
              + state.inputSize()
              + " that the input log (size "
              + latest.size()
              + ") does not have: "
              + invalid.reason());
    }

    // Keys changed by this state, and their value logs before it (null for new keys).
    Map<String, @Nullable ValueLog> undo = new HashMap<>();
    try {
      for (long i = inputSize; i < state.inputSize(); i++) {
        for (String key : new TreeSet<>(mapFunction.keys(inputEntries.get(i)))) {
          if (!CanonicalKey.isValid(key)) {
            throw new IllegalStateException(
                "the mapping function returned a key that is not canonical for input entry " + i);
          }
          ValueLog log = valueLogs.get(key);
          if (!undo.containsKey(key)) {
            undo.put(key, log == null ? null : log.copy());
          }
          if (log == null) {
            log = new ValueLog();
            valueLogs.put(key, log);
          }
          log.append(i);
        }
      }
      for (String key : undo.keySet()) {
        valueRoots.put(key, Objects.requireNonNull(valueLogs.get(key)).root());
      }
    } catch (IOException | RuntimeException e) {
      rollBack(undo);
      throw e;
    }

    Hash root = PrefixTree.rootHash(valueRoots);
    if (!root.equals(state.mptRoot())) {
      rollBack(undo);
      throw new AuditException(
          Reason.MPT_ROOT_MISMATCH,
          index,
          "state "
              + index
              + " commits to MPT root "
              + state.mptRoot()
              + ", but input entries ["
              + from
              + ", "
              + state.inputSize()
              + ") map to "
              + root);
    }
    inputSize = state.inputSize();
    mptRoot = root;
    return state;
  }

  private void rollBack(Map<String, @Nullable ValueLog> undo) {
    for (Map.Entry<String, @Nullable ValueLog> change : undo.entrySet()) {
      String key = change.getKey();
      ValueLog before = change.getValue();
      if (before == null) {
        valueLogs.remove(key);
        valueRoots.remove(key);
      } else {
        valueLogs.put(key, before);
        valueRoots.put(key, before.root());
      }
    }
  }

  /** Reads a log's entries in order, one verified entry bundle at a time. */
  static final class Entries {
    private final TiledTree tree;
    private long bundleIndex = -1;
    private List<byte[]> bundle = List.of();

    Entries(TiledTree tree) {
      this.tree = tree;
    }

    byte[] get(long index) throws IOException {
      long wanted = index / TileId.FULL_WIDTH;
      if (wanted != bundleIndex) {
        bundle = tree.readEntries(wanted);
        bundleIndex = wanted;
      }
      return bundle.get((int) (index % TileId.FULL_WIDTH));
    }
  }
}
