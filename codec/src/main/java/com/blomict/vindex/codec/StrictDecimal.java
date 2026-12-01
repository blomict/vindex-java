package com.blomict.vindex.codec;

/**
 * Strict ASCII decimal codec for unsigned 64-bit integers, as used for tree sizes and entry
 * indices in C2SP formats (for example {@code c2sp.org/tlog-checkpoint}).
 *
 * <p>The only accepted grammar is {@code "0" | [1-9][0-9]*} with a value of at most
 * 2<sup>64</sup>&nbsp;&minus;&nbsp;1. Unlike {@link Long#parseUnsignedLong(String)}, this rejects a
 * leading {@code '+'}, leading zeros and non-ASCII digits.
 *
 * <p>Values are carried as the unsigned bit pattern in a {@code long}. Values above {@link
 * Long#MAX_VALUE} therefore look negative: always compare them with {@link
 * Long#compareUnsigned(long, long)}, never with {@code <}.
 */
public final class StrictDecimal {

  /** Number of digits in 2^64 - 1 ({@code 18446744073709551615}). */
  private static final int MAX_DIGITS = 20;

  /** Largest value that can be multiplied by ten without unsigned overflow. */
  private static final long MAX_BEFORE_TIMES_TEN = Long.divideUnsigned(-1L, 10);

  private StrictDecimal() {}

  /**
   * Parses a canonical unsigned decimal.
   *
   * @param text the untrusted input
   * @return the value as an unsigned bit pattern
   * @throws MalformedEncodingException if {@code text} is not canonical or exceeds 2^64 - 1
   */
  public static long parseUnsigned(CharSequence text) {
    int length = text.length();
    if (length == 0) {
      throw new MalformedEncodingException("decimal is empty");
    }
    if (length > MAX_DIGITS) {
      throw new MalformedEncodingException("decimal has more than " + MAX_DIGITS + " digits");
    }
    if (length > 1 && text.charAt(0) == '0') {
      throw new MalformedEncodingException("decimal has a leading zero");
    }
    long value = 0;
    for (int i = 0; i < length; i++) {
      char c = text.charAt(i);
      // Deliberately not Character.isDigit: that accepts non-ASCII digits such as U+0661.
      if (c < '0' || c > '9') {
        throw new MalformedEncodingException("decimal has a non-digit at index " + i);
      }
      if (Long.compareUnsigned(value, MAX_BEFORE_TIMES_TEN) > 0) {
        throw new MalformedEncodingException("decimal exceeds 2^64 - 1");
      }
      long timesTen = value * 10;
      long next = timesTen + (c - '0');
      if (Long.compareUnsigned(next, timesTen) < 0) {
        throw new MalformedEncodingException("decimal exceeds 2^64 - 1");
      }
      value = next;
    }
    return value;
  }

  /**
   * Formats an unsigned value in canonical form.
   *
   * @param unsignedValue the value as an unsigned bit pattern
   * @return the canonical decimal string
   */
  public static String format(long unsignedValue) {
    return Long.toUnsignedString(unsignedValue);
  }
}
