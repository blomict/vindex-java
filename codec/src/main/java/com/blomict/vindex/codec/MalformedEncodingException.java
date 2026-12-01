package com.blomict.vindex.codec;

/**
 * Thrown when untrusted input is not in the exact canonical form a C2SP format requires.
 *
 * <p>Messages describe the rule that was broken, never the input itself, so attacker-controlled
 * bytes cannot leak into logs or error responses.
 */
public final class MalformedEncodingException extends IllegalArgumentException {
  private static final long serialVersionUID = 1L;

  MalformedEncodingException(String reason) {
    super(reason);
  }
}
