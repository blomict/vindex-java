package com.blomict.vindex.auditor;

/**
 * Thrown when an audit finds an index state that is false, or a log that changed its history.
 *
 * <p>Every reason except the two log forks is proof that the index operator published a false
 * state: the evidence is the output log entry at {@link #stateIndex()}, which the output log's
 * signed checkpoint commits to, together with the input log.
 */
public final class AuditException extends RuntimeException {
  private static final long serialVersionUID = 1L;

  /** Why the audit stopped. */
  public enum Reason {
    /** The state entry is not a well-formed {@code c2sp.org/tlog-vindex-state@v1} record. */
    MALFORMED_STATE,
    /** The state is over a different input log. */
    INPUT_ORIGIN_MISMATCH,
    /** The state's start index differs from the index's configured one. */
    START_MISMATCH,
    /** The state covers fewer input log entries than the state before it. */
    INPUT_SIZE_DECREASED,
    /** The state's input root is not the input log's root at its size: a forked input log. */
    INPUT_ROOT_MISMATCH,
    /** The state's prefix tree root is not the one the input log entries map to. */
    MPT_ROOT_MISMATCH,
    /** The output log is inconsistent with the checkpoint audited before. */
    OUTPUT_LOG_FORKED,
    /** The input log is inconsistent with the checkpoint audited against before. */
    INPUT_LOG_FORKED,
  }

  /** Why the audit stopped. */
  private final Reason reason;

  /** The output log index of the first state that was not accepted. */
  private final long stateIndex;

  AuditException(Reason reason, long stateIndex, String message) {
    super(message);
    this.reason = reason;
    this.stateIndex = stateIndex;
  }

  AuditException(Reason reason, long stateIndex, String message, Throwable cause) {
    super(message, cause);
    this.reason = reason;
    this.stateIndex = stateIndex;
  }

  /**
   * Returns why the audit stopped.
   *
   * @return the reason
   */
  public Reason reason() {
    return reason;
  }

  /**
   * Returns the output log index of the first state that was not accepted: the false state, or for
   * a log fork, the next state to audit.
   *
   * @return the index
   */
  public long stateIndex() {
    return stateIndex;
  }
}
