package com.blomict.vindex.index;

/**
 * Thrown when an index response is malformed or its proofs do not verify.
 *
 * <p>Verification fails closed: a {@link KeyLookup} or {@link ValuesPage} exists only for responses
 * that verified completely. Messages describe the rule that failed and do not echo the response.
 */
public final class IndexVerificationException extends RuntimeException {
  private static final long serialVersionUID = 1L;

  IndexVerificationException(String message) {
    super(message);
  }

  IndexVerificationException(String message, Throwable cause) {
    super(message, cause);
  }
}
