package com.blomict.vindex.note;

/**
 * Thrown when an untrusted signed note or checkpoint does not follow its wire format exactly.
 *
 * <p>Messages describe the rule that was broken, never the input itself, so attacker-controlled
 * bytes cannot leak into logs or error responses.
 */
public final class MalformedNoteException extends IllegalArgumentException {
  private static final long serialVersionUID = 1L;

  MalformedNoteException(String reason) {
    super(reason);
  }

  MalformedNoteException(String reason, Throwable cause) {
    super(reason, cause);
  }
}
