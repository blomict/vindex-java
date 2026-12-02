package com.blomict.vindex.auditor;

import com.blomict.vindex.index.CanonicalKey;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The mapping function that files an entry under each of its words, implemented from this prose
 * definition:
 *
 * <blockquote>
 * The keys of an entry are its fields, as split by Go's {@code bytes.Fields} (at runs of Unicode
 * white space, reading the entry as UTF-8), that are canonical keys.
 * </blockquote>
 *
 * <p>The details that matter are the ones a careless tokenizer gets wrong. White space is exactly
 * Go's {@code unicode.IsSpace}: ASCII tab, line feed, vertical tab, form feed, carriage return and
 * space, U+0085, U+00A0, and the Unicode White_Space characters U+1680, U+2000 to U+200A, U+2028,
 * U+2029, U+202F, U+205F and U+3000. Invalid UTF-8 never separates fields, not even an overlong
 * encoding of a space. A field with a byte outside 0x21 to 0x7E, or longer than 1024 bytes, is not
 * a key, but it still separates its neighbours.
 *
 * <p>The entry is scanned byte by byte rather than decoded: a white space character starts with an
 * ASCII byte or a UTF-8 lead byte, which can never be inside a character that starts earlier, so
 * testing each position for a valid encoding of white space finds exactly the separators Go finds.
 */
public final class WhitespaceFields implements MapFunction {

  /** Creates the mapping function; it has no state. */
  public WhitespaceFields() {}

  @Override
  public List<String> keys(byte[] entry) {
    List<String> keys = new ArrayList<>();
    int start = -1;
    boolean printable = true;
    int i = 0;
    while (i <= entry.length) {
      // The end of the entry ends the last field like white space does.
      int space = i == entry.length ? 1 : spaceAt(entry, i);
      if (space > 0) {
        if (start >= 0 && printable && i - start <= CanonicalKey.MAX_LENGTH) {
          keys.add(new String(Arrays.copyOfRange(entry, start, i), StandardCharsets.US_ASCII));
        }
        start = -1;
        i += space;
        continue;
      }
      if (start < 0) {
        start = i;
        printable = true;
      }
      int b = entry[i] & 0xff;
      printable &= b >= 0x21 && b <= 0x7e;
      i++;
    }
    return keys;
  }

  /** The length of the white space character encoded at {@code i}, or 0 if there is none. */
  static int spaceAt(byte[] entry, int i) {
    int b0 = entry[i] & 0xff;
    if (b0 < 0x80) {
      return b0 == ' ' || (b0 >= '\t' && b0 <= '\r') ? 1 : 0;
    }
    // Every non-ASCII white space character is 2 or 3 bytes long in UTF-8.
    if (b0 >= 0xc2 && b0 <= 0xdf && i + 1 < entry.length && isContinuation(entry[i + 1])) {
      int codePoint = (b0 & 0x1f) << 6 | (entry[i + 1] & 0x3f);
      return isSpace(codePoint) ? 2 : 0;
    }
    if (b0 >= 0xe0 && b0 <= 0xef && i + 2 < entry.length) {
      int b1 = entry[i + 1] & 0xff;
      // Reject overlong encodings (E0 80..9F) and surrogates (ED A0..BF), as Go does.
      int min = b0 == 0xe0 ? 0xa0 : 0x80;
      int max = b0 == 0xed ? 0x9f : 0xbf;
      if (b1 < min || b1 > max || !isContinuation(entry[i + 2])) {
        return 0;
      }
      int codePoint = (b0 & 0x0f) << 12 | (b1 & 0x3f) << 6 | (entry[i + 2] & 0x3f);
      return isSpace(codePoint) ? 3 : 0;
    }
    return 0;
  }

  private static boolean isContinuation(byte b) {
    return (b & 0xc0) == 0x80;
  }

  /** Go's {@code unicode.IsSpace} for code points above U+007F. */
  static boolean isSpace(int codePoint) {
    return switch (codePoint) {
      case 0x85, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000 -> true;
      default -> codePoint >= 0x2000 && codePoint <= 0x200a;
    };
  }
}
