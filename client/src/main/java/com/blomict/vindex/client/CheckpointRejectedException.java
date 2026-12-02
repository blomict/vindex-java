package com.blomict.vindex.client;

/**
 * Thrown when a validly signed checkpoint still cannot be accepted: it misses the trust policy, is
 * for another log, or is inconsistent with a checkpoint seen earlier.
 *
 * <p>An inconsistent checkpoint is evidence that the log rewrote its history or is showing
 * different clients different views, and is worth reporting.
 */
public final class CheckpointRejectedException extends RuntimeException {
  private static final long serialVersionUID = 1L;

  CheckpointRejectedException(String message) {
    super(message);
  }
}
