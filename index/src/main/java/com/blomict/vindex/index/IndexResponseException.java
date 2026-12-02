package com.blomict.vindex.index;

import java.io.IOException;

/**
 * Thrown when an index answers a lookup with an HTTP error, such as 413 when a prefix matches more
 * keys than the server allows, or 503 before it has published any state.
 */
public final class IndexResponseException extends IOException {
  private static final long serialVersionUID = 1L;

  /** The HTTP status code. */
  private final int status;

  IndexResponseException(int status, String message) {
    super(message);
    this.status = status;
  }

  /**
   * Returns the HTTP status code.
   *
   * @return the status code
   */
  public int status() {
    return status;
  }
}
