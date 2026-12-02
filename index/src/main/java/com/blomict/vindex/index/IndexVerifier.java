package com.blomict.vindex.index;

import com.blomict.vindex.client.CheckpointPolicy;
import com.blomict.vindex.client.CheckpointRejectedException;
import com.blomict.vindex.codec.MalformedEncodingException;
import com.blomict.vindex.codec.StrictBase64;
import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.ProofVerifier;
import com.blomict.vindex.merkle.Rfc6962;
import com.blomict.vindex.note.Checkpoint;
import com.blomict.vindex.note.MalformedNoteException;
import com.blomict.vindex.note.NoteVerificationException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Verifies c2sp.org/tlog-vindex responses, following the spec's "Verifying a Lookup" section and
 * the additional checks of the Go reference client.
 *
 * <p>A {@code keys} response is trusted only if:
 *
 * <ol>
 *   <li>its output log checkpoint satisfies the output log's {@link CheckpointPolicy} (log key and
 *       witness quorum);
 *   <li>its state entry is the latest entry of that checkpoint, by inclusion proof;
 *   <li>the state is for the configured input log; and
 *   <li>the Merkle Patricia Trie proof shows that the matches are exactly the keys in the index
 *       equal to, or starting with, the target: none added, none left out.
 * </ol>
 *
 * <p>A {@code values} page is trusted only if, together with the hashes summarizing older entries,
 * it rebuilds the value log root committed in the trie.
 *
 * <p>Instances are immutable and safe to share between threads.
 */
public final class IndexVerifier {

  private static final String KEYS_HEADER = "c2sp.org/tlog-vindex-keys@v1";
  private static final String VALUES_HEADER = "c2sp.org/tlog-vindex-values@v1";
  private static final String PROOF_HEADER = "c2sp.org/tlog-proof@v1";

  /** The most inclusion proof hashes a tlog-proof may carry, as in the Go reference client. */
  private static final int MAX_PROOF_HASHES = 63;

  private static final Hash ZERO = Hash.of(new byte[Hash.SIZE]);

  private final CheckpointPolicy outputLogPolicy;
  private final String inputOrigin;

  private IndexVerifier(CheckpointPolicy outputLogPolicy, String inputOrigin) {
    this.outputLogPolicy = outputLogPolicy;
    this.inputOrigin = inputOrigin;
  }

  /**
   * Creates a verifier for one index.
   *
   * @param outputLogPolicy the policy for the index's output log, whose origin it names
   * @param inputOrigin the origin of the input log the index covers
   * @return the verifier
   */
  public static IndexVerifier create(CheckpointPolicy outputLogPolicy, String inputOrigin) {
    return new IndexVerifier(outputLogPolicy, inputOrigin);
  }

  /**
   * Verifies a {@code /keys} response.
   *
   * @param body the response body
   * @param target the key or prefix that was looked up
   * @param mode whether {@code target} is a key or a prefix
   * @return the verified lookup
   * @throws IllegalArgumentException if {@code target} is not a canonical key
   * @throws IndexVerificationException if the response is malformed or does not verify
   */
  public KeyLookup verifyKeys(byte[] body, String target, LookupMode mode) {
    if (!CanonicalKey.isValid(target)) {
      throw new IllegalArgumentException("lookup target is not a canonical key");
    }
    int split = indexOf(body, 0);
    if (split < 0) {
      throw new IndexVerificationException("keys response has no empty line before its proof");
    }
    KeysBlock keys = KeysBlock.parse(Arrays.copyOfRange(body, 0, split + 1));
    Binding binding = verifyBinding(Arrays.copyOfRange(body, split + 2, body.length));
    IndexState state = binding.state();
    if (state.inputSize() == state.from() && !keys.matches().isEmpty()) {
      throw new IndexVerificationException("keys response has matches for an empty range");
    }
    for (KeyMatch match : keys.matches()) {
      if (match.valueRoot().equals(ZERO) || match.valueRoot().equals(Mpt.EMPTY)) {
        throw new IndexVerificationException("keys response has an empty value log root");
      }
    }
    byte[] targetBytes = CanonicalKey.bytes(target);
    ProofReader proof = keys.proof();
    Hash root = state.mptRoot();
    List<KeyMatch> matches = keys.matches();
    if (matches.isEmpty()) {
      verifyAbsence(targetBytes, mode, proof, root);
    } else if (mode == LookupMode.KEY) {
      if (matches.size() != 1 || !matches.get(0).key().equals(target)) {
        throw new IndexVerificationException("key lookup returned keys other than the target");
      }
      Mpt.verifyPath(
          Mpt.leafHash(targetBytes, matches.get(0).valueRoot()),
          targetBytes,
          targetBytes,
          proof,
          Mpt.MAX_SPLIT_BIT + 1,
          root);
    } else {
      for (KeyMatch match : matches) {
        if (!match.key().startsWith(target)) {
          throw new IndexVerificationException("prefix lookup returned a key outside the prefix");
        }
      }
      // The matches rebuild the prefix's subtree, and the steps above it must all split before
      // the end of the prefix, so no key under the prefix can have been left out.
      Mpt.verifyPath(
          Mpt.treeHash(matches), targetBytes, targetBytes, proof, 8 * targetBytes.length, root);
    }
    return new KeyLookup(target, mode, state, binding.checkpoint(), matches);
  }

  /** No key matched: the proof must lead to an empty trie, or to a leaf that does not match. */
  private static void verifyAbsence(byte[] target, LookupMode mode, ProofReader proof, Hash root) {
    if (root.equals(Mpt.EMPTY)) {
      if (proof.hasMore()) {
        throw new IndexVerificationException("proof for an empty index is not empty");
      }
      return;
    }
    if (!proof.hasMore()) {
      throw new IndexVerificationException("absence proof is empty");
    }
    byte[] pathKey = proof.lengthPrefixed();
    String key = new String(pathKey, StandardCharsets.ISO_8859_1);
    if (!CanonicalKey.isValid(key)) {
      throw new IndexVerificationException("absence proof ends at an invalid key");
    }
    byte[] pathValue = proof.lengthPrefixed();
    if (pathValue.length != Hash.SIZE) {
      throw new IndexVerificationException("absence proof leaf value is not 32 bytes");
    }
    String targetKey = new String(target, StandardCharsets.ISO_8859_1);
    boolean matches = mode == LookupMode.KEY ? key.equals(targetKey) : key.startsWith(targetKey);
    if (matches) {
      throw new IndexVerificationException("absence proof ends at a key that matches the target");
    }
    Mpt.verifyPath(
        Mpt.leafHash(pathKey, Hash.of(pathValue)),
        target,
        pathKey,
        proof,
        Mpt.MAX_SPLIT_BIT + 1,
        root);
  }

  /**
   * Verifies a {@code /values} page.
   *
   * @param body the response body
   * @param valueRoot the value log root of the entries before {@code before}: the key's {@link
   *     KeyMatch#valueRoot()} for the first page, then the previous page's {@link
   *     ValuesPage#olderRoot()}
   * @param from the index's start, from {@link IndexState#from()}
   * @param before the cursor the page was requested with
   * @return the verified page
   * @throws IllegalArgumentException if the parameters cannot describe a non-empty page
   * @throws IndexVerificationException if the page is malformed or does not verify
   */
  public ValuesPage verifyValues(byte[] body, Hash valueRoot, long from, long before) {
    if (valueRoot.equals(ZERO) || valueRoot.equals(Mpt.EMPTY)) {
      throw new IllegalArgumentException("value root must be of a non-empty value log");
    }
    if (from < 0 || before < 1 || from >= before) {
      throw new IllegalArgumentException("[from, before) must be a non-empty range");
    }
    String text = new String(body, StandardCharsets.ISO_8859_1);
    if (!text.endsWith("\n") || text.endsWith("\n\n")) {
      throw new IndexVerificationException("values response is not terminated by one newline");
    }
    int split = text.indexOf("\n\n");
    if (split < 0 || text.indexOf("\n\n", split + 1) >= 0) {
      throw new IndexVerificationException("values response needs exactly one empty line");
    }
    List<String> header = lines(text.substring(0, split + 1));
    if (header.size() < 2 || !header.get(0).equals(VALUES_HEADER)) {
      throw new IndexVerificationException("values response has the wrong header");
    }
    if (!header.get(1).startsWith("preceding ")) {
      throw new IndexVerificationException("values response lacks the preceding line");
    }
    long preceding = IndexState.decimal(header.get(1).substring("preceding ".length()));
    List<Hash> older = new ArrayList<>();
    for (String line : header.subList(2, header.size())) {
      older.add(IndexState.hash(line));
    }
    if (older.size() != Long.bitCount(preceding)) {
      throw new IndexVerificationException("values response has the wrong number of range hashes");
    }
    List<Long> indices = new ArrayList<>();
    for (String line : lines(text.substring(split + 2))) {
      long index = IndexState.decimal(line);
      if (!indices.isEmpty() && index <= indices.get(indices.size() - 1)) {
        throw new IndexVerificationException("values response indices are not increasing");
      }
      indices.add(index);
    }
    long first = indices.get(0);
    if (first < from || indices.get(indices.size() - 1) >= before) {
      throw new IndexVerificationException("values response indices are outside [from, before)");
    }
    if (preceding > first - from) {
      throw new IndexVerificationException("values response claims more older entries than fit");
    }
    if (!valueLogRoot(older, preceding, indices).equals(valueRoot)) {
      throw new IndexVerificationException("values response does not match the value log root");
    }
    return new ValuesPage(preceding, indices, preceding == 0 ? null : fold(older));
  }

  /**
   * The value log root of {@code preceding} older leaves, given as their compact range, followed by
   * {@code indices}: append each leaf to the compact range, merging as the count's trailing one
   * bits dictate, then fold the range from right to left.
   */
  static Hash valueLogRoot(List<Hash> olderRange, long preceding, List<Long> indices) {
    List<Hash> range = new ArrayList<>(olderRange);
    long count = preceding;
    for (long index : indices) {
      Hash hash = Rfc6962.leafHash(uint64(index));
      for (long c = count; (c & 1) == 1; c >>>= 1) {
        hash = Rfc6962.nodeHash(range.remove(range.size() - 1), hash);
      }
      range.add(hash);
      count++;
    }
    return fold(range);
  }

  private static Hash fold(List<Hash> range) {
    Hash hash = range.get(range.size() - 1);
    for (int i = range.size() - 2; i >= 0; i--) {
      hash = Rfc6962.nodeHash(range.get(i), hash);
    }
    return hash;
  }

  private static byte[] uint64(long value) {
    byte[] bytes = new byte[Long.BYTES];
    for (int i = 0; i < bytes.length; i++) {
      bytes[i] = (byte) (value >>> (56 - 8 * i));
    }
    return bytes;
  }

  /** The output log binding: a tlog-proof that the state entry is the output log's latest. */
  private record Binding(IndexState state, Checkpoint checkpoint) {}

  private Binding verifyBinding(byte[] section) {
    int split = indexOf(section, 0);
    if (split < 0) {
      throw new IndexVerificationException("tlog-proof has no empty line before its checkpoint");
    }
    List<String> lines =
        lines(new String(Arrays.copyOfRange(section, 0, split + 1), StandardCharsets.ISO_8859_1));
    if (lines.size() < 3 || !lines.get(0).equals(PROOF_HEADER)) {
      throw new IndexVerificationException("tlog-proof has the wrong header");
    }
    if (lines.size() - 3 > MAX_PROOF_HASHES) {
      throw new IndexVerificationException("tlog-proof has too many inclusion proof hashes");
    }
    if (!lines.get(1).startsWith("extra ")) {
      throw new IndexVerificationException("tlog-proof lacks the state entry in its extra line");
    }
    byte[] entry;
    try {
      entry = StrictBase64.decode(lines.get(1).substring("extra ".length()));
    } catch (MalformedEncodingException e) {
      throw new IndexVerificationException("tlog-proof extra line is not canonical base64", e);
    }
    if (entry.length == 0) {
      throw new IndexVerificationException("tlog-proof extra line is empty");
    }
    if (!lines.get(2).startsWith("index ")) {
      throw new IndexVerificationException("tlog-proof lacks the index line");
    }
    long index = IndexState.decimal(lines.get(2).substring("index ".length()));
    List<Hash> inclusion = new ArrayList<>();
    for (String line : lines.subList(3, lines.size())) {
      inclusion.add(IndexState.hash(line));
    }
    Checkpoint checkpoint;
    try {
      checkpoint = outputLogPolicy.verify(Arrays.copyOfRange(section, split + 2, section.length));
    } catch (MalformedNoteException | NoteVerificationException | CheckpointRejectedException e) {
      throw new IndexVerificationException("output log checkpoint rejected: " + e.getMessage(), e);
    }
    if (checkpoint.size() < 1 || index != checkpoint.size() - 1) {
      throw new IndexVerificationException("state entry is not the output log's latest entry");
    }
    if (!ProofVerifier.verifyInclusion(
            Rfc6962.leafHash(entry), index, checkpoint.size(), inclusion, checkpoint.rootHash())
        .isValid()) {
      throw new IndexVerificationException("state entry is not in the output log");
    }
    IndexState state = IndexState.parse(entry);
    if (!state.inputOrigin().equals(inputOrigin)) {
      throw new IndexVerificationException("index is for a different input log");
    }
    return new Binding(state, checkpoint);
  }

  /** The proof and matched keys before the empty line of a keys response. */
  private record KeysBlock(ProofReader proof, List<KeyMatch> matches) {

    static KeysBlock parse(byte[] block) {
      List<String> lines = lines(new String(block, StandardCharsets.ISO_8859_1));
      if (lines.size() < 2 || !lines.get(0).equals(KEYS_HEADER)) {
        throw new IndexVerificationException("keys response has the wrong header");
      }
      byte[] proof;
      String proofLine = lines.get(1);
      if (proofLine.equals("proof")) {
        proof = new byte[0];
      } else if (proofLine.startsWith("proof ")) {
        try {
          proof = StrictBase64.decode(proofLine.substring("proof ".length()));
        } catch (MalformedEncodingException e) {
          throw new IndexVerificationException("keys response proof is not canonical base64", e);
        }
        if (proof.length == 0) {
          throw new IndexVerificationException("keys response has an empty proof after a space");
        }
      } else {
        throw new IndexVerificationException("keys response lacks the proof line");
      }
      List<KeyMatch> matches = new ArrayList<>();
      for (String line : lines.subList(2, lines.size())) {
        int space = line.indexOf(' ');
        if (space < 0 || line.indexOf(' ', space + 1) >= 0) {
          throw new IndexVerificationException("keys response match line is malformed");
        }
        String key = line.substring(0, space);
        if (!CanonicalKey.isValid(key)) {
          throw new IndexVerificationException("keys response has an invalid key");
        }
        if (!matches.isEmpty() && matches.get(matches.size() - 1).key().compareTo(key) >= 0) {
          throw new IndexVerificationException("keys response keys are not strictly increasing");
        }
        matches.add(new KeyMatch(key, IndexState.hash(line.substring(space + 1))));
      }
      return new KeysBlock(new ProofReader(proof), matches);
    }
  }

  /** Splits text that ends in a newline into its lines; a line may not be empty. */
  private static List<String> lines(String text) {
    List<String> lines = new ArrayList<>();
    for (int start = 0; start < text.length(); ) {
      int end = text.indexOf('\n', start);
      if (end < 0) {
        throw new IndexVerificationException("index response line lacks a newline");
      }
      if (end == start) {
        throw new IndexVerificationException("index response has an unexpected empty line");
      }
      lines.add(text.substring(start, end));
      start = end + 1;
    }
    return lines;
  }

  /** The index of the first {@code "\n\n"} at or after {@code from}, or -1. */
  private static int indexOf(byte[] data, int from) {
    for (int i = from; i + 1 < data.length; i++) {
      if (data[i] == '\n' && data[i + 1] == '\n') {
        return i;
      }
    }
    return -1;
  }
}
