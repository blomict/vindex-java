package com.blomict.vindex.index;

/**
 * Canonical keys: the normalized search subjects of a verifiable index, such as the module path
 * {@code golang.org/x/crypto} or the reversed domain {@code com.example.mail.}.
 *
 * <p>A canonical key is 1 to 1024 printable ASCII characters from {@code !} (0x21) to {@code ~}
 * (0x7E): no spaces, control characters or non-ASCII. Because no key contains 0x00, byte prefixes
 * of keys are exactly the subtrees of the index's prefix tree.
 */
public final class CanonicalKey {

  /** The longest canonical key, in bytes. */
  public static final int MAX_LENGTH = 1024;

  private CanonicalKey() {}

  /**
   * Whether {@code key} is a canonical key.
   *
   * @param key the candidate key
   * @return whether it is 1 to 1024 characters, each from 0x21 to 0x7E
   */
  public static boolean isValid(String key) {
    if (key.isEmpty() || key.length() > MAX_LENGTH) {
      return false;
    }
    for (int i = 0; i < key.length(); i++) {
      char c = key.charAt(i);
      if (c < 0x21 || c > 0x7e) {
        return false;
      }
    }
    return true;
  }

  static byte[] bytes(String key) {
    byte[] bytes = new byte[key.length()];
    for (int i = 0; i < bytes.length; i++) {
      bytes[i] = (byte) key.charAt(i);
    }
    return bytes;
  }
}
