package com.blomict.vindex.merkle;

/** The outcome of verifying a proof: either valid, or invalid for one precise reason. */
public sealed interface Verification {

  /**
   * Returns whether the proof verified.
   *
   * @return {@code true} only for {@link Valid}
   */
  boolean isValid();

  /** The proof verified. */
  record Valid() implements Verification {
    @Override
    public boolean isValid() {
      return true;
    }
  }

  /**
   * The proof did not verify.
   *
   * @param reason why verification failed
   */
  record Invalid(Reason reason) implements Verification {
    @Override
    public boolean isValid() {
      return false;
    }
  }

  /** Why a proof failed to verify. */
  enum Reason {
    /** The leaf index is not smaller than the tree size. */
    INDEX_OUT_OF_RANGE,
    /** The old tree size is larger than the new tree size. */
    OLD_SIZE_EXCEEDS_NEW_SIZE,
    /** The proof has more hashes than the tree shape allows. */
    PROOF_TOO_LONG,
    /** The proof has fewer hashes than the tree shape requires. */
    PROOF_TOO_SHORT,
    /** The proof must be empty for these sizes but is not. */
    PROOF_NOT_EMPTY,
    /** The recomputed root does not match the expected root. */
    ROOT_MISMATCH,
  }
}
