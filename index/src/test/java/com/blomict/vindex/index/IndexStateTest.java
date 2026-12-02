package com.blomict.vindex.index;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class IndexStateTest {

  private static final String EMPTY = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
  private static final String ZERO = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";

  /** The example from the tlog-vindex spec. */
  private static final String SPEC =
      """
      c2sp.org/tlog-vindex-state@v1
      input-origin example.com/inputlog
      from 0
      input-size 98765
      input-root lxDZaupAJAxWNRnEK4esZKdB8d/Lq+JZGw+GBWCUK58=
      mpt-root UFxpN2pP0tW3wQ5xlaluI6r0iIjoc08s2nFK+nnL1uE=
      """;

  private static IndexState parse(String text) {
    return IndexState.parse(text.getBytes(StandardCharsets.ISO_8859_1));
  }

  @Test
  void parsesTheSpecExample() {
    IndexState state = parse(SPEC);
    assertEquals("example.com/inputlog", state.inputOrigin());
    assertEquals(0, state.from());
    assertEquals(98765, state.inputSize());
    assertEquals("lxDZaupAJAxWNRnEK4esZKdB8d/Lq+JZGw+GBWCUK58=", state.inputRoot().toString());
    assertEquals("UFxpN2pP0tW3wQ5xlaluI6r0iIjoc08s2nFK+nnL1uE=", state.mptRoot().toString());
  }

  @Test
  void allowsInternalSpacesInTheOriginAndAnIndexedSuffix() {
    IndexState state =
        parse(
            SPEC.replace("example.com/inputlog", "my log")
                .replace("from 0", "from 98765")
                .replace("UFxpN2pP0tW3wQ5xlaluI6r0iIjoc08s2nFK+nnL1uE=", EMPTY));
    assertEquals("my log", state.inputOrigin());
    assertEquals(98765, state.from());
  }

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      quoteCharacter = '"',
      ignoreLeadingAndTrailingWhitespace = false,
      value = {
        "c2sp.org/tlog-vindex-state@v1|c2sp.org/tlog-vindex-state@v2|six lines",
        "input-origin example.com/inputlog|input-origin  example.com/inputlog|printable ASCII",
        "input-origin example.com/inputlog|input-origin example.com/inputlog |printable ASCII",
        "input-origin example.com/inputlog|input-origin |printable ASCII",
        "input-origin example.com/inputlog|origin example.com/inputlog|input-origin line",
        "from 0|from 00|malformed decimal",
        "from 0|from 98766|from beyond input-size",
        "input-size 98765|input-size 9223372036854775808|above 2^63 - 1",
        "input-size 98765|input-size +98765|malformed decimal",
        "lxDZaupAJAxWNRnEK4esZKdB8d/Lq+JZGw+GBWCUK58=|lxDZaupAJAxWNRnEK4esZKdB8d/Lq+JZGw+GBWCUK59=|canonical base64",
        "lxDZaupAJAxWNRnEK4esZKdB8d/Lq+JZGw+GBWCUK58=|" + ZERO + "|all-zero input-root",
        "mpt-root UFxpN2pP0tW3wQ5xlaluI6r0iIjoc08s2nFK+nnL1uE=|mpt-root|mpt-root line",
      })
  void rejectsMalformedEntries(String original, String replacement, String message) {
    IndexVerificationException e =
        assertThrows(
            IndexVerificationException.class, () -> parse(SPEC.replace(original, replacement)));
    assertEquals(true, String.valueOf(e.getMessage()).contains(message), e.getMessage());
  }

  @Test
  void rejectsLayoutAndImpossibleRoots() {
    assertThrows(IndexVerificationException.class, () -> parse(SPEC.strip()));
    assertThrows(IndexVerificationException.class, () -> parse(SPEC + "extra\n"));
    assertThrows(IndexVerificationException.class, () -> parse(SPEC.replace("\n", "\r\n")));
    assertThrows(
        IndexVerificationException.class,
        () -> parse(SPEC.replace("example.com/", "example.com\u0001")));
    assertThrows(
        IndexVerificationException.class,
        () -> parse(SPEC.replace("example.com/", "example.com\u00e9")));
    assertThrows(
        IndexVerificationException.class,
        () -> parse(SPEC.replace("example.com/", "example.com\u007f")));
    String emptyInput = SPEC.replace("input-size 98765", "input-size 0");
    assertThrows(IndexVerificationException.class, () -> parse(emptyInput));
    String emptyRange = SPEC.replace("from 0", "from 98765");
    IndexVerificationException e =
        assertThrows(IndexVerificationException.class, () -> parse(emptyRange));
    assertEquals("index state entry has a non-empty MPT for an empty range", e.getMessage());
  }
}
