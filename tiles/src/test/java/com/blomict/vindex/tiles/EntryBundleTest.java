package com.blomict.vindex.tiles;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.charset.StandardCharsets;
import java.util.HexFormat;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class EntryBundleTest {

  @Test
  void decodesEntriesIncludingEmptyOnes() throws Exception {
    List<byte[]> entries = EntryBundle.decode(hex("0000" + "0003616263" + "0000"), 3);
    assertEquals(3, entries.size());
    assertArrayEquals(new byte[0], entries.get(0));
    assertArrayEquals("abc".getBytes(StandardCharsets.US_ASCII), entries.get(1));
    assertArrayEquals(new byte[0], entries.get(2));
  }

  @Test
  void decodesTheLongestPossibleEntry() throws Exception {
    byte[] bundle = new byte[2 + 65535];
    bundle[0] = (byte) 0xff;
    bundle[1] = (byte) 0xff;
    assertEquals(65535, EntryBundle.decode(bundle, 1).get(0).length);
  }

  @ParameterizedTest
  @CsvSource({
    "'', 1, 'wrong number of entries: expected 1, got 0'",
    "00, 1, ends inside a length prefix",
    "000361, 1, ends inside an entry",
    "0001610001, 2, ends inside an entry",
    "00016100016200, 1, more than 1 entries",
    "00016100016200, 3, ends inside a length prefix",
    "000161, 2, 'wrong number of entries: expected 2, got 1'",
  })
  void rejectsMalformedBundles(String bundle, int count, String message) {
    InvalidTileException e =
        assertThrows(InvalidTileException.class, () -> EntryBundle.decode(hex(bundle), count));
    assertTrue(String.valueOf(e.getMessage()).contains(message), e.getMessage());
  }

  private static byte[] hex(String s) {
    return HexFormat.of().parseHex(s);
  }
}
