package com.blomict.vindex.index;

import com.blomict.vindex.merkle.Hash;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayDeque;
import java.util.Arrays;
import java.util.Deque;
import java.util.List;

/**
 * The path-compressed binary Merkle Patricia Trie of c2sp.org/tlog-vindex: bit extraction, node
 * hashing, subtree hashing and path verification.
 */
final class Mpt {

  /** The highest split bit two distinct canonical keys can have. */
  static final int MAX_SPLIT_BIT = 8 * CanonicalKey.MAX_LENGTH;

  /** The hash of the empty trie, SHA-256 of the empty string. */
  static final Hash EMPTY = sha256(new byte[0]);

  private Mpt() {}

  /**
   * The bit at position {@code b} of a key padded with a 0x00 terminator and then 0xFF bytes, so
   * that no key is a bit-prefix of another.
   */
  static int bit(byte[] key, int b) {
    int index = b / 8;
    int padded = index < key.length ? key[index] & 0xff : index == key.length ? 0x00 : 0xff;
    return (padded >> (7 - b % 8)) & 1;
  }

  /** The first bit position at which two distinct keys differ. */
  static int splitBit(byte[] x, byte[] y) {
    int length = Math.max(x.length, y.length) + 1;
    for (int i = 0; i < length; i++) {
      int a = paddedByte(x, i);
      int b = paddedByte(y, i);
      if (a != b) {
        return 8 * i + Integer.numberOfLeadingZeros(a ^ b) - 24;
      }
    }
    throw new IllegalArgumentException("keys are equal");
  }

  private static int paddedByte(byte[] key, int index) {
    return index < key.length ? key[index] & 0xff : index == key.length ? 0x00 : 0xff;
  }

  /** {@code SHA-256(0x00 || uvarint(len(key)) || key || uvarint(32) || value)}. */
  static Hash leafHash(byte[] key, Hash value) {
    MessageDigest sha256 = newDigest();
    sha256.update((byte) 0x00);
    sha256.update(uvarint(key.length));
    sha256.update(key);
    sha256.update((byte) Hash.SIZE);
    sha256.update(value.toBytes());
    return Hash.of(sha256.digest());
  }

  /** {@code SHA-256(0x01 || uvarint(b) || left || right)}. */
  static Hash innerHash(int b, Hash left, Hash right) {
    MessageDigest sha256 = newDigest();
    sha256.update((byte) 0x01);
    sha256.update(uvarint(b));
    sha256.update(left.toBytes());
    sha256.update(right.toBytes());
    return Hash.of(sha256.digest());
  }

  /**
   * The root hash of the trie over {@code matches}, which must be sorted by strictly increasing
   * key.
   *
   * <p>This is the single pass the spec describes, without recursion: in sorted order, the trie is
   * the Cartesian tree of the split bits between adjacent keys, with the smallest split at the
   * root. Each pending left subtree waits on a stack until a split at a smaller bit closes it.
   */
  static Hash treeHash(List<KeyMatch> matches) {
    if (matches.isEmpty()) {
      return EMPTY;
    }
    record Pending(Hash left, int bit) {}
    Deque<Pending> stack = new ArrayDeque<>();
    byte[] previous = CanonicalKey.bytes(matches.get(0).key());
    Hash current = leafHash(previous, matches.get(0).valueRoot());
    for (int i = 1; i < matches.size(); i++) {
      byte[] key = CanonicalKey.bytes(matches.get(i).key());
      int b = splitBit(previous, key);
      while (!stack.isEmpty() && stack.peek().bit() > b) {
        Pending pending = stack.pop();
        current = innerHash(pending.bit(), pending.left(), current);
      }
      stack.push(new Pending(current, b));
      current = leafHash(key, matches.get(i).valueRoot());
      previous = key;
    }
    while (!stack.isEmpty()) {
      Pending pending = stack.pop();
      current = innerHash(pending.bit(), pending.left(), current);
    }
    return current;
  }

  /**
   * Verifies the path steps from {@code node} up to {@code root}, following the bits of {@code
   * target}, which must agree with those of {@code pathKey} at every step.
   *
   * @param bitLimit every split bit must be below this
   */
  static void verifyPath(
      Hash node, byte[] target, byte[] pathKey, ProofReader steps, int bitLimit, Hash root) {
    Hash hash = node;
    int previous = bitLimit;
    while (steps.hasMore()) {
      long b = steps.uvarint();
      // Varints are unsigned: one above 2^63 - 1 reads as negative and is out of range too.
      if (b < 0 || b >= previous) {
        throw new IndexVerificationException(
            "proof split bits are not strictly decreasing within bounds");
      }
      int split = (int) b;
      Hash sibling = steps.hash();
      int direction = bit(target, split);
      if (direction != bit(pathKey, split)) {
        throw new IndexVerificationException("proof path leaves the target's branch");
      }
      hash = direction == 0 ? innerHash(split, hash, sibling) : innerHash(split, sibling, hash);
      previous = split;
    }
    if (!hash.equals(root)) {
      throw new IndexVerificationException("proof does not lead to the committed MPT root");
    }
  }

  private static byte[] uvarint(long value) {
    byte[] buffer = new byte[10];
    int length = 0;
    long v = value;
    while ((v & ~0x7fL) != 0) {
      buffer[length++] = (byte) ((v & 0x7f) | 0x80);
      v >>>= 7;
    }
    buffer[length++] = (byte) v;
    return Arrays.copyOf(buffer, length);
  }

  static Hash sha256(byte[] data) {
    MessageDigest sha256 = newDigest();
    sha256.update(data);
    return Hash.of(sha256.digest());
  }

  private static MessageDigest newDigest() {
    try {
      return MessageDigest.getInstance("SHA-256");
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is mandatory in every JDK", e);
    }
  }
}
