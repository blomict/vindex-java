package com.blomict.vindex.codec;

import static java.nio.charset.StandardCharsets.US_ASCII;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Base64;
import java.util.SplittableRandom;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class StrictBase64Test {

  private static final String ALPHABET =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

  /** Test vectors from RFC 4648 §10. */
  @ParameterizedTest
  @CsvSource(
      value = {
        "'', ''",
        "f, Zg==",
        "fo, Zm8=",
        "foo, Zm9v",
        "foob, Zm9vYg==",
        "fooba, Zm9vYmE=",
        "foobar, Zm9vYmFy",
      })
  void matchesRfc4648Vectors(String plain, String encoded) {
    byte[] bytes = plain.getBytes(US_ASCII);
    assertEquals(encoded, StrictBase64.encode(bytes));
    assertArrayEquals(bytes, StrictBase64.decode(encoded));
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "Zg", // missing padding: the JDK decoder accepts this
        "Zm8", // missing padding
        "Zg=", // partial padding
        "Zh==", // non-zero trailing bits: the JDK decodes this to "f" as well
        "Zm9=", // non-zero trailing bits
        "Zg===", // too much padding
        "Zg==Zg==", // data after padding
        "=Zm9", // padding first
        "Zm9v\n", // trailing newline
        " Zm9v", // leading space
        "Zm9 v", // embedded space
        "Zm9v_w==", // URL-safe alphabet
        "Zm-v", // URL-safe alphabet
        "Zm9vé===", // non-ASCII
        "\u0000\u0000\u0000\u0000", // NUL characters
      })
  void rejectsNonCanonicalInput(String text) {
    assertThrows(MalformedEncodingException.class, () -> StrictBase64.decode(text));
  }

  /**
   * For one byte, the second character carries 2 data bits and 4 unused bits. Of the 16 variants
   * that differ only in the unused bits, exactly one (all zero) is canonical; the JDK decoder
   * accepts all 16.
   */
  @Test
  void exhaustivelyRejectsNonZeroTrailingBitsForOneByte() {
    for (int b = 0; b < 256; b++) {
      byte[] bytes = {(byte) b};
      String canonical = StrictBase64.encode(bytes);
      int dataBits = ALPHABET.indexOf(canonical.charAt(1)) & 0b110000;
      for (int unused = 0; unused < 16; unused++) {
        String candidate =
            canonical.charAt(0) + String.valueOf(ALPHABET.charAt(dataBits | unused)) + "==";
        assertArrayEquals(bytes, Base64.getDecoder().decode(candidate), "JDK accepts " + candidate);
        if (unused == 0) {
          assertArrayEquals(bytes, StrictBase64.decode(candidate));
        } else {
          assertThrows(MalformedEncodingException.class, () -> StrictBase64.decode(candidate));
        }
      }
    }
  }

  /**
   * For two bytes, the third character carries 4 data bits and 2 unused bits. Of the 4 variants,
   * exactly one is canonical. Every one of the 65,536 two-byte values is checked.
   */
  @Test
  void exhaustivelyRejectsNonZeroTrailingBitsForTwoBytes() {
    for (int value = 0; value < 65_536; value++) {
      byte[] bytes = {(byte) (value >>> 8), (byte) value};
      String canonical = StrictBase64.encode(bytes);
      int dataBits = ALPHABET.indexOf(canonical.charAt(2)) & 0b111100;
      for (int unused = 0; unused < 4; unused++) {
        String candidate = canonical.substring(0, 2) + ALPHABET.charAt(dataBits | unused) + "=";
        if (unused == 0) {
          assertArrayEquals(bytes, StrictBase64.decode(candidate));
        } else {
          assertThrows(MalformedEncodingException.class, () -> StrictBase64.decode(candidate));
        }
      }
    }
  }

  @Test
  void randomBytesRoundTrip() {
    var random = new SplittableRandom(0xBA5E64);
    for (int i = 0; i < 10_000; i++) {
      byte[] bytes = new byte[random.nextInt(0, 100)];
      random.nextBytes(bytes);
      assertArrayEquals(bytes, StrictBase64.decode(StrictBase64.encode(bytes)));
    }
  }

  @Test
  void decodeFixedAcceptsExactLength() {
    byte[] hash = new byte[32];
    hash[31] = 1;
    assertArrayEquals(hash, StrictBase64.decodeFixed(StrictBase64.encode(hash), 32));
  }

  @Test
  void decodeFixedAcceptsAnExpectedLengthOfZero() {
    assertArrayEquals(new byte[0], StrictBase64.decodeFixed("", 0));
    assertThrows(MalformedEncodingException.class, () -> StrictBase64.decodeFixed("AA==", 0));
  }

  @Test
  void decodeFixedRejectsWrongLength() {
    String thirtyOneBytes = StrictBase64.encode(new byte[31]);
    String thirtyThreeBytes = StrictBase64.encode(new byte[33]);
    assertThrows(
        MalformedEncodingException.class, () -> StrictBase64.decodeFixed(thirtyOneBytes, 32));
    assertThrows(
        MalformedEncodingException.class, () -> StrictBase64.decodeFixed(thirtyThreeBytes, 32));
  }

  @Test
  void decodeFixedRejectsNegativeLengthAsProgrammerError() {
    var e = assertThrows(IllegalArgumentException.class, () -> StrictBase64.decodeFixed("", -1));
    assertEquals(IllegalArgumentException.class, e.getClass());
  }

  @Test
  void decodeFixedRejectsOversizedInputBeforeDecoding() {
    String huge = "A".repeat(1_000_000);
    var e =
        assertThrows(MalformedEncodingException.class, () -> StrictBase64.decodeFixed(huge, 32));
    assertEquals("base64 does not encode exactly 32 bytes", e.getMessage());
  }

  @Test
  void decodeReturnsFreshArray() {
    String encoded = StrictBase64.encode(new byte[] {1, 2, 3});
    byte[] first = StrictBase64.decode(encoded);
    first[0] = 99;
    assertArrayEquals(new byte[] {1, 2, 3}, StrictBase64.decode(encoded));
  }

  @Test
  void errorMessagesNeverEchoInput() {
    var e = assertThrows(MalformedEncodingException.class, () -> StrictBase64.decode("Zh=="));
    assertEquals("base64 is not canonical", e.getMessage());
  }
}
