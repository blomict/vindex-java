package com.blomict.vindex.note;

/**
 * Thrown when a well-formed signed note does not carry a valid signature from a trusted key.
 *
 * <p>Verification fails closed: there is no way to obtain a {@link VerifiedNote} for a note that
 * failed, so forgetting to handle this exception cannot cause an unverified note to be trusted.
 */
public final class NoteVerificationException extends RuntimeException {
  private static final long serialVersionUID = 1L;

  /** Why verification failed. */
  public enum Reason {
    /** No signature in the note is from a trusted key. */
    NO_TRUSTED_SIGNATURE,
    /** A signature from a trusted key is invalid, so the whole note is rejected. */
    INVALID_SIGNATURE
  }

  /** Why verification failed; part of the serialized form. */
  private final Reason reason;

  NoteVerificationException(Reason reason, String message) {
    super(message);
    this.reason = reason;
  }

  /**
   * Returns why verification failed.
   *
   * @return the reason
   */
  public Reason reason() {
    return reason;
  }
}
