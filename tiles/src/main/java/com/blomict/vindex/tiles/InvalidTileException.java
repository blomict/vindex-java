package com.blomict.vindex.tiles;

import java.io.IOException;

/**
 * Thrown when a tile or entry bundle from the log is malformed or does not match the checkpoint.
 *
 * <p>This is an {@link IOException} because it means the source served bad data.
 * c2sp.org/tlog-tiles logs can be served from several URL prefixes, and clients should try another
 * one.
 */
public final class InvalidTileException extends IOException {
  private static final long serialVersionUID = 1L;

  InvalidTileException(String message) {
    super(message);
  }
}
