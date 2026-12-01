package com.blomict.vindex.codec;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.SplittableRandom;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class StrictDecimalTest {

  @ParameterizedTest
  @CsvSource({
    "0, 0",
    "1, 1",
    "42, 42",
    "9223372036854775807, 9223372036854775807",
    "9223372036854775808, -9223372036854775808",
    "18446744073709551615, -1",
  })
  void acceptsCanonicalValues(String text, long expectedBits) {
    assertEquals(expectedBits, StrictDecimal.parseUnsigned(text));
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "", // empty
        "00", // leading zero
        "01", // leading zero
        "+1", // sign accepted by Long.parseUnsignedLong
        "-1", // sign
        " 1", // whitespace
        "1 ", // whitespace
        "1a", // non-digit
        "0x1", // hex prefix
        "1_000", // separator
        "١", // ARABIC-INDIC DIGIT ONE: Character.isDigit would accept it
        "１", // FULLWIDTH DIGIT ONE
        "18446744073709551616", // 2^64
        "99999999999999999999", // 20 digits, overflows
        "184467440737095516150", // 21 digits
      })
  void rejectsNonCanonicalInput(String text) {
    assertThrows(MalformedEncodingException.class, () -> StrictDecimal.parseUnsigned(text));
  }

  @Test
  void errorMessageNeverEchoesInput() {
    var e =
        assertThrows(
            MalformedEncodingException.class, () -> StrictDecimal.parseUnsigned("1evil"));
    assertEquals("decimal has a non-digit at index 1", e.getMessage());
  }

  @Test
  void formatThenParseRoundTripsAndMatchesJdk() {
    // Fixed seed keeps the test deterministic; a failure is reproducible from the seed.
    var random = new SplittableRandom(0x5EED);
    for (int i = 0; i < 100_000; i++) {
      long value = random.nextLong();
      String text = StrictDecimal.format(value);
      assertEquals(value, StrictDecimal.parseUnsigned(text));
      assertEquals(Long.parseUnsignedLong(text), StrictDecimal.parseUnsigned(text));
    }
  }

  @Test
  void boundaryValuesRoundTrip() {
    long[] boundaries = {0L, 1L, 9L, 10L, Long.MAX_VALUE, Long.MIN_VALUE, -2L, -1L};
    for (long value : boundaries) {
      assertEquals(value, StrictDecimal.parseUnsigned(StrictDecimal.format(value)));
    }
  }
}
