package com.blomict.vindex.note;

import java.nio.charset.StandardCharsets;

/** Validation of key names, cosigner names and log origins. */
final class KeyNames {

  /** c2sp.org/tlog-cosignature limits cosigner names and log origins to 255 bytes of UTF-8. */
  static final int MAX_COSIGNER_NAME_BYTES = 255;

  private KeyNames() {}

  /**
   * Whether {@code name} is a valid signed-note key name: non-empty, and free of Unicode spaces,
   * plus signs and control characters.
   *
   * <p>Control characters are rejected because a note may not contain them, so a key with such a
   * name could never match a signature. Unpaired surrogates are rejected because they cannot be
   * encoded as UTF-8.
   */
  static boolean isValidKeyName(String name) {
    if (name.isEmpty()) {
      return false;
    }
    for (int i = 0; i < name.length(); ) {
      int c = name.codePointAt(i);
      // Not Character.isSurrogate((char) c): the cast would truncate supplementary code points,
      // turning U+1D800 into U+D800.
      if (c == '+'
          || c < 0x20
          || isUnicodeSpace(c)
          || Character.getType(c) == Character.SURROGATE) {
        return false;
      }
      i += Character.charCount(c);
    }
    return true;
  }

  /**
   * Whether {@code name} is a valid cosigner name or log origin: a valid key name of at most
   * {@value #MAX_COSIGNER_NAME_BYTES} bytes of UTF-8.
   */
  static boolean isValidCosignerName(String name) {
    return isValidKeyName(name)
        && name.getBytes(StandardCharsets.UTF_8).length <= MAX_COSIGNER_NAME_BYTES;
  }

  /**
   * Whether {@code c} is a space in the sense of Go's {@code unicode.IsSpace}, which the reference
   * implementation uses for key names.
   *
   * <p>{@link Character#isWhitespace(int)} is a different set: it excludes no-break spaces such as
   * U+00A0 and includes the separators U+001C to U+001F. {@link Character#isSpaceChar(int)} (the
   * Unicode Zs, Zl and Zp categories) plus tab, line feed, vertical tab, form feed, carriage return
   * and U+0085 is exactly Go's set; a test checks every code point against Go's output.
   */
  static boolean isUnicodeSpace(int c) {
    return Character.isSpaceChar(c) || (c >= '\t' && c <= '\r') || c == 0x85;
  }
}
