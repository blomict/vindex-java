package com.blomict.vindex.codec;

import java.util.Base64;

/**
 * Strict codec for standard, padded base64 (RFC 4648 §4), as required by C2SP formats such as
 * {@code c2sp.org/signed-note} and {@code c2sp.org/tlog-checkpoint}.
 *
 * <p>Those specs require decoders to reject non-canonical input. The JDK's {@link
 * Base64#getDecoder() basic decoder} does not: it accepts missing padding and ignores non-zero
 * unused bits in the final quantum, so {@code "Zh=="} decodes to the same byte as the canonical
 * {@code "Zg=="}. Two implementations that disagree on whether a string is valid can disagree on
 * whether a signature or proof is valid.
 *
 * <p>This class accepts a string only if it is exactly the canonical encoding of the bytes it
 * decodes to. Because the canonical encoding of any byte string is unique, re-encoding the
 * decoded bytes and comparing with the input rejects every non-canonical form: missing or partial
 * padding, non-zero trailing bits, whitespace, line breaks, data after padding and the URL-safe
 * alphabet.
 */
public final class StrictBase64 {

  private static final Base64.Encoder ENCODER = Base64.getEncoder();
  private static final Base64.Decoder DECODER = Base64.getDecoder();

  private StrictBase64() {}

  /**
   * Decodes canonical base64.
   *
   * @param text the untrusted input
   * @return the decoded bytes, in a new array owned by the caller
   * @throws MalformedEncodingException if {@code text} is not canonical base64
   */
  public static byte[] decode(CharSequence text) {
    String input = text.toString();
    byte[] decoded;
    try {
      decoded = DECODER.decode(input);
    } catch (IllegalArgumentException e) {
      // The JDK message can contain input-derived offsets; report only the rule.
      throw new MalformedEncodingException("base64 is malformed");
    }
    if (!ENCODER.encodeToString(decoded).equals(input)) {
      throw new MalformedEncodingException("base64 is not canonical");
    }
    return decoded;
  }

  /**
   * Decodes canonical base64 that must decode to exactly {@code expectedLength} bytes, such as a
   * 32-byte SHA-256 hash.
   *
   * @param text the untrusted input
   * @param expectedLength the required decoded length
   * @return the decoded bytes, in a new array owned by the caller
   * @throws MalformedEncodingException if {@code text} is not canonical base64 of that length
   */
  public static byte[] decodeFixed(CharSequence text, int expectedLength) {
    if (expectedLength < 0) {
      throw new IllegalArgumentException("expectedLength must not be negative");
    }
    // Check the encoded length first, so oversized input is rejected before decoding.
    if (text.length() != encodedLength(expectedLength)) {
      throw new MalformedEncodingException(
          "base64 does not encode exactly " + expectedLength + " bytes");
    }
    byte[] decoded = decode(text);
    if (decoded.length != expectedLength) {
      throw new MalformedEncodingException(
          "base64 does not encode exactly " + expectedLength + " bytes");
    }
    return decoded;
  }

  /**
   * Encodes bytes as canonical, padded base64.
   *
   * @param bytes the bytes to encode
   * @return the canonical encoding
   */
  public static String encode(byte[] bytes) {
    return ENCODER.encodeToString(bytes);
  }

  private static int encodedLength(int byteLength) {
    return Math.multiplyExact((byteLength + 2) / 3, 4);
  }
}
