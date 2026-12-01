package com.blomict.vindex.merkle;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;

/**
 * The RFC 6962 Merkle tree hash functions (RFC 9162 §2.1.1), with SHA-256.
 *
 * <p>Leaves and interior nodes use different one-byte prefixes, so a leaf can never be passed off
 * as an interior node (a second-preimage attack on the tree).
 */
public final class Rfc6962 {

  private static final byte LEAF_PREFIX = 0x00;
  private static final byte NODE_PREFIX = 0x01;

  /** The hash of an empty tree: SHA-256 of the empty string. */
  public static final Hash EMPTY_ROOT = Hash.wrap(newDigest().digest());

  private Rfc6962() {}

  /**
   * Hashes a leaf: {@code SHA-256(0x00 || data)}.
   *
   * @param data the leaf contents
   * @return the leaf hash
   */
  public static Hash leafHash(byte[] data) {
    MessageDigest digest = newDigest();
    digest.update(LEAF_PREFIX);
    digest.update(data);
    return Hash.wrap(digest.digest());
  }

  /**
   * Hashes an interior node: {@code SHA-256(0x01 || left || right)}.
   *
   * @param left the left child
   * @param right the right child
   * @return the node hash
   */
  public static Hash nodeHash(Hash left, Hash right) {
    MessageDigest digest = newDigest();
    digest.update(NODE_PREFIX);
    left.updateDigest(digest);
    right.updateDigest(digest);
    return Hash.wrap(digest.digest());
  }

  private static MessageDigest newDigest() {
    try {
      return MessageDigest.getInstance("SHA-256");
    } catch (NoSuchAlgorithmException e) {
      // Every Java SE implementation must support SHA-256.
      throw new IllegalStateException("SHA-256 is not available", e);
    }
  }
}
