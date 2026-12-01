package com.blomict.vindex.note;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class KeyNamesTest {

  @Test
  void unicodeSpacesMatchGoForEveryCodePoint() {
    Set<Integer> goSpaces = new HashSet<>();
    for (String line : TestNotes.resourceLines("go-unicode-spaces.txt")) {
      if (!line.startsWith("#")) {
        goSpaces.add(Integer.parseInt(line, 16));
      }
    }
    assertEquals(25, goSpaces.size());
    List<String> mismatches = new ArrayList<>();
    for (int c = 0; c <= Character.MAX_CODE_POINT; c++) {
      if (KeyNames.isUnicodeSpace(c) != goSpaces.contains(c)) {
        mismatches.add(Integer.toHexString(c));
      }
    }
    assertEquals(List.of(), mismatches);
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "example.com/log",
        "oid/1.3.6.1.4.1.11129",
        "a",
        "café",
        "日本語",
        "a\u007fb", // DEL is not a control character below U+0020
        "a—b",
        "a" + (char) 0xD835 + (char) 0xDD18 + "b", // U+1D518, a supplementary character
        "a" + (char) 0xD836 + (char) 0xDC00 + "b" // U+1D800: its low 16 bits look like a surrogate
      })
  void acceptsValidKeyNames(String name) {
    assertTrue(KeyNames.isValidKeyName(name));
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "",
        "a+b",
        "+",
        "a b",
        "a" + (char) 0x00A0 + "b", // no-break space: not Java whitespace, but a Unicode space
        "a" + (char) 0x2007 + "b", // figure space
        "a" + (char) 0x3000 + "b", // ideographic space
        "a" + (char) 0x2028 + "b", // line separator
        "a\u0085b",
        "a\tb",
        "a\nb",
        "a\u0001b",
        "a\u001fb",
        "\uD800",
        "a\uDC00",
        "\uDC00\uD800"
      })
  void rejectsInvalidKeyNames(String name) {
    assertFalse(KeyNames.isValidKeyName(name));
  }

  @Test
  void cosignerNamesAreLimitedTo255BytesOfUtf8() {
    assertTrue(KeyNames.isValidCosignerName("a".repeat(255)));
    assertFalse(KeyNames.isValidCosignerName("a".repeat(256)));
    // "é" is two bytes in UTF-8: the limit counts bytes, not characters.
    assertTrue(KeyNames.isValidCosignerName("é".repeat(127) + "a"));
    assertFalse(KeyNames.isValidCosignerName("é".repeat(128)));
    assertFalse(KeyNames.isValidCosignerName("a b"));
  }
}
