package com.blomict.vindex.merkle;

import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import org.jspecify.annotations.Nullable;

/** An immutable 32-byte SHA-256 hash. */
public final class Hash {

  /** Size of a SHA-256 hash in bytes. */
  public static final int SIZE = 32;

  private final byte[] bytes;

  private Hash(byte[] bytes) {
    this.bytes = bytes;
  }

  /**
   * Creates a hash from exactly {@value #SIZE} bytes. The input is copied.
   *
   * @param bytes the hash bytes
   * @return the hash
   * @throws IllegalArgumentException if {@code bytes} is not {@value #SIZE} bytes long
   */
  public static Hash of(byte[] bytes) {
    if (bytes.length != SIZE) {
      throw new IllegalArgumentException("hash must be " + SIZE + " bytes, was " + bytes.length);
    }
    return new Hash(bytes.clone());
  }

  /** Wraps a freshly computed digest without copying; only for digests owned by this package. */
  static Hash wrap(byte[] digest) {
    return new Hash(digest);
  }

  /**
   * Returns a copy of the hash bytes.
   *
   * @return a new array of {@value #SIZE} bytes
   */
  public byte[] toBytes() {
    return bytes.clone();
  }

  /** Feeds the hash bytes to a digest without exposing the internal array. */
  void updateDigest(MessageDigest digest) {
    digest.update(bytes);
  }

  /** Compares in constant time, so equality checks do not leak how many bytes matched. */
  @Override
  public boolean equals(@Nullable Object other) {
    return other instanceof Hash that && MessageDigest.isEqual(bytes, that.bytes);
  }

  @Override
  public int hashCode() {
    return Arrays.hashCode(bytes);
  }

  /** Returns the standard padded base64 encoding, as used in C2SP formats. */
  @Override
  public String toString() {
    return Base64.getEncoder().encodeToString(bytes);
  }
}
