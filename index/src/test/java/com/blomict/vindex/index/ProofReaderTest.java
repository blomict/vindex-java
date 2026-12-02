package com.blomict.vindex.index;

import static com.blomict.vindex.index.MptTest.hex;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class ProofReaderTest {

  @ParameterizedTest
  @CsvSource({
    "00, 0",
    "01, 1",
    "7f, 127",
    "8001, 128",
    "ff7f, 16383",
    "808001, 16384",
    "8040, 8192",
    "ffffffffffffffff7f, 9223372036854775807",
    "ffffffffffffffffff01, -1", // 2^64 - 1, as a signed long
  })
  void decodesMinimalVarints(String encoded, long value) {
    ProofReader reader = new ProofReader(hex(encoded));
    assertEquals(value, reader.uvarint());
    assertFalse(reader.hasMore());
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "8000", // non-minimal zero
        "ff00", // trailing zero continuation byte
        "ffffffffffffffffff02", // 65 bits
        "ffffffffffffffffff81", // a continuation bit on the tenth byte
        "8080808080808080808001", // eleven bytes
        "80", // truncated
        "",
      })
  void rejectsMalformedVarints(String encoded) {
    assertThrows(IndexVerificationException.class, () -> new ProofReader(hex(encoded)).uvarint());
  }

  @Test
  void rejectsTruncatedFields() {
    assertThrows(
        IndexVerificationException.class, () -> new ProofReader(hex("0561")).lengthPrefixed());
    // A length of 2^64 - 1 must be rejected cleanly, not crash the array copy.
    assertThrows(
        IndexVerificationException.class,
        () -> new ProofReader(hex("ffffffffffffffffff01")).lengthPrefixed());
    assertThrows(IndexVerificationException.class, () -> new ProofReader(new byte[31]).hash());
    assertEquals(2, new ProofReader(hex("026162")).lengthPrefixed().length);
    assertEquals(0, new ProofReader(hex("00")).lengthPrefixed().length);
    // Two bytes too long, after the length byte itself: never padded with zeros.
    assertThrows(
        IndexVerificationException.class, () -> new ProofReader(hex("0361")).lengthPrefixed());
    // A hash that starts after a varint and is one byte short.
    ProofReader shortHash = new ProofReader(new byte[32]);
    assertEquals(0, shortHash.uvarint());
    assertThrows(IndexVerificationException.class, shortHash::hash);
  }
}
