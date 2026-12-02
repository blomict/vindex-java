package com.blomict.vindex.client;

import com.blomict.vindex.note.Checkpoint;
import com.blomict.vindex.note.NoteVerifier;
import com.blomict.vindex.note.SignedNote;
import com.blomict.vindex.note.VerifiedNote;
import com.blomict.vindex.note.VerifiedSignature;
import com.blomict.vindex.note.VerifierKey;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * Which checkpoints of one log to accept: those signed by one of the log's keys and cosigned by at
 * least a quorum of distinct witnesses.
 *
 * <p>A log key alone proves only that the log signed the checkpoint, not that every client sees the
 * same one. Witnesses cosign a checkpoint only after checking that it is consistent with every
 * earlier checkpoint they saw, so a quorum of them makes a split view much harder to hide.
 *
 * <p>Witnesses are counted by name: a witness that cosigns with several keys, such as an Ed25519
 * and an ML-DSA-44 key, counts once. Instances are immutable and safe to share between threads.
 */
public final class CheckpointPolicy {

  private final String origin;
  private final Set<VerifierKey> logKeys;
  private final Set<VerifierKey> witnessKeys;
  private final int witnessQuorum;
  private final NoteVerifier verifier;

  private CheckpointPolicy(
      String origin, Set<VerifierKey> logKeys, Set<VerifierKey> witnessKeys, int witnessQuorum) {
    this.origin = origin;
    this.logKeys = Set.copyOf(logKeys);
    this.witnessKeys = Set.copyOf(witnessKeys);
    this.witnessQuorum = witnessQuorum;
    List<VerifierKey> all = new ArrayList<>(logKeys);
    all.addAll(witnessKeys);
    this.verifier = NoteVerifier.of(all);
  }

  /**
   * Starts a policy for the log with the given origin.
   *
   * @param origin the log's checkpoint origin
   * @return a builder
   */
  public static Builder builder(String origin) {
    return new Builder(origin);
  }

  /**
   * Returns the origin of the log this policy is for.
   *
   * @return the origin
   */
  public String origin() {
    return origin;
  }

  /**
   * Parses, verifies and checks a signed checkpoint.
   *
   * @param signedCheckpoint the untrusted signed note
   * @return the checkpoint
   * @throws com.blomict.vindex.note.MalformedNoteException if it is not a well-formed checkpoint
   * @throws com.blomict.vindex.note.NoteVerificationException if a trusted signature is invalid or
   *     there is none
   * @throws CheckpointRejectedException if it is not for this log, lacks the log's signature, or
   *     has fewer than the required witness cosignatures
   */
  public Checkpoint verify(byte[] signedCheckpoint) {
    VerifiedNote note = verifier.verify(SignedNote.parse(signedCheckpoint));
    boolean signedByLog = false;
    Set<String> witnesses = new HashSet<>();
    for (VerifiedSignature signature : note.signatures()) {
      if (logKeys.contains(signature.key())) {
        signedByLog = true;
      }
      if (witnessKeys.contains(signature.key())) {
        witnesses.add(signature.key().name());
      }
    }
    if (!signedByLog) {
      throw new CheckpointRejectedException("checkpoint is not signed by the log");
    }
    if (witnesses.size() < witnessQuorum) {
      throw new CheckpointRejectedException(
          "checkpoint has cosignatures from "
              + witnesses.size()
              + " of the "
              + witnessQuorum
              + " required witnesses");
    }
    Checkpoint checkpoint = Checkpoint.from(note);
    if (!checkpoint.origin().equals(origin)) {
      throw new CheckpointRejectedException("checkpoint is for a different log");
    }
    return checkpoint;
  }

  /** Builds a {@link CheckpointPolicy}. */
  public static final class Builder {
    private final String origin;
    private final Set<VerifierKey> logKeys = new HashSet<>();
    private final Set<VerifierKey> witnessKeys = new HashSet<>();
    private int witnessQuorum;

    private Builder(String origin) {
      this.origin = origin;
    }

    /**
     * Trusts a key of the log itself. Any one of the log's keys is enough.
     *
     * @param key the log key
     * @return this builder
     */
    public Builder logKey(VerifierKey key) {
      logKeys.add(key);
      return this;
    }

    /**
     * Trusts a witness key.
     *
     * @param key the witness's cosigning key
     * @return this builder
     */
    public Builder witness(VerifierKey key) {
      witnessKeys.add(key);
      return this;
    }

    /**
     * Sets how many distinct witnesses must cosign. The default is 0: the log's signature alone.
     *
     * @param quorum the number of witnesses
     * @return this builder
     */
    public Builder witnessQuorum(int quorum) {
      this.witnessQuorum = quorum;
      return this;
    }

    /**
     * Builds the policy.
     *
     * @return the policy
     * @throws IllegalArgumentException if there is no log key, a key is both a log and a witness
     *     key, or the quorum is negative or larger than the number of distinct witnesses
     */
    public CheckpointPolicy build() {
      if (logKeys.isEmpty()) {
        throw new IllegalArgumentException("at least one log key is required");
      }
      if (logKeys.stream().anyMatch(witnessKeys::contains)) {
        throw new IllegalArgumentException("a key cannot be both a log key and a witness key");
      }
      long witnesses = witnessKeys.stream().map(VerifierKey::name).distinct().count();
      if (witnessQuorum < 0 || witnessQuorum > witnesses) {
        throw new IllegalArgumentException(
            "witness quorum must be from 0 to the number of distinct witnesses, " + witnesses);
      }
      return new CheckpointPolicy(origin, logKeys, witnessKeys, witnessQuorum);
    }
  }
}
