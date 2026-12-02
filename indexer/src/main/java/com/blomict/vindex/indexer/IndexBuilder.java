package com.blomict.vindex.indexer;

import com.blomict.vindex.auditor.MapFunction;
import com.blomict.vindex.index.CanonicalKey;
import com.blomict.vindex.index.IndexState;
import com.blomict.vindex.index.IndexVerificationException;
import com.blomict.vindex.index.PrefixTree;
import com.blomict.vindex.merkle.Hash;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;
import java.util.concurrent.ConcurrentHashMap;

/**
 * Builds a verifiable index (c2sp.org/tlog-vindex) as the input log grows: maps each entry to its
 * keys, appends the entry index to each key's value log, and publishes index states.
 *
 * <p>Appending and publishing must happen on one thread at a time; snapshots it has published can
 * be read concurrently with both.
 */
public final class IndexBuilder {

  private final String inputOrigin;
  private final long from;
  private final MapFunction mapFunction;

  private final Map<String, KeyOccurrences> occurrences = new ConcurrentHashMap<>();
  private final TreeMap<String, Hash> valueRoots = new TreeMap<>();
  private final Set<String> changed = new HashSet<>();
  private long inputSize;

  private IndexBuilder(String inputOrigin, long from, MapFunction mapFunction) {
    this.inputOrigin = inputOrigin;
    this.from = from;
    this.mapFunction = mapFunction;
    this.inputSize = from;
  }

  /**
   * Creates an empty index.
   *
   * @param inputOrigin the input log's checkpoint origin
   * @param from the first input log entry to index
   * @param mapFunction the index's mapping function
   * @return the builder
   * @throws IllegalArgumentException if {@code from} is negative or the origin is not trimmed
   *     printable ASCII
   */
  public static IndexBuilder create(String inputOrigin, long from, MapFunction mapFunction) {
    if (from < 0) {
      throw new IllegalArgumentException("the start index must not be negative");
    }
    if (inputOrigin.isEmpty()
        || inputOrigin.strip().length() != inputOrigin.length()
        || !inputOrigin.chars().allMatch(c -> c >= 0x20 && c <= 0x7e)) {
      throw new IllegalArgumentException("the input origin must be trimmed printable ASCII");
    }
    return new IndexBuilder(inputOrigin, from, mapFunction);
  }

  /**
   * Returns the number of input log entries indexed: the index of the next entry to append.
   *
   * @return the input size
   */
  public long inputSize() {
    return inputSize;
  }

  /**
   * Indexes the next input log entry, at index {@link #inputSize()}.
   *
   * @param entry the entry bytes, which the caller has verified against the input log
   * @throws IllegalStateException if the mapping function returns a key that is not canonical; the
   *     entry is then not indexed
   */
  public void append(byte[] entry) {
    Set<String> keys = new TreeSet<>(mapFunction.keys(entry));
    for (String key : keys) {
      if (!CanonicalKey.isValid(key)) {
        throw new IllegalStateException(
            "the mapping function returned a key that is not canonical for input entry "
                + inputSize);
      }
    }
    for (String key : keys) {
      occurrences.computeIfAbsent(key, k -> new KeyOccurrences()).append(inputSize);
      changed.add(key);
    }
    inputSize++;
  }

  /**
   * Publishes an index state over the entries appended so far.
   *
   * @param inputRoot the input log's root hash at {@link #inputSize()}
   * @return the snapshot, which answers lookups against the new state
   * @throws IllegalArgumentException if the root is impossible for the size: not the empty root for
   *     an empty log, or all zeros
   */
  public IndexSnapshot publish(Hash inputRoot) {
    for (String key : changed) {
      KeyOccurrences keyOccurrences = Objects.requireNonNull(occurrences.get(key));
      valueRoots.put(key, keyOccurrences.root(keyOccurrences.size()));
    }
    changed.clear();
    PrefixTree tree = PrefixTree.of(valueRoots);
    Base64.Encoder base64 = Base64.getEncoder();
    byte[] entry =
        ("c2sp.org/tlog-vindex-state@v1\n"
                + ("input-origin " + inputOrigin + "\n")
                + ("from " + from + "\n")
                + ("input-size " + inputSize + "\n")
                + ("input-root " + base64.encodeToString(inputRoot.toBytes()) + "\n")
                + ("mpt-root " + base64.encodeToString(tree.rootHash().toBytes()) + "\n"))
            .getBytes(StandardCharsets.US_ASCII);
    IndexState state;
    try {
      state = IndexState.parse(entry);
    } catch (IndexVerificationException e) {
      throw new IllegalArgumentException("input root is impossible for the input size", e);
    }
    return new IndexSnapshot(state, entry, tree, occurrences);
  }
}
