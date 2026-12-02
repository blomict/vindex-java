package com.blomict.vindex.cli;

/** Thrown for invalid command-line usage, which exits with status 2. */
final class UsageException extends RuntimeException {
  private static final long serialVersionUID = 1L;

  UsageException(String message) {
    super(message);
  }
}
