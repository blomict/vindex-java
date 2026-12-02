package com.blomict.vindex.auditor;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.nio.charset.StandardCharsets;
import java.util.List;
import org.junit.jupiter.api.Test;

class FirstFieldPerLineTest {

  private static List<String> keys(String entry) {
    return new FirstFieldPerLine().keys(entry.getBytes(StandardCharsets.UTF_8));
  }

  @Test
  void takesTheFirstFieldOfEachLine() {
    assertEquals(List.of("a", "c"), keys("a b\nc d"));
    assertEquals(List.of("a", "c"), keys("  a b\n\t c d\n"));
    assertEquals(List.of("key+1&x=y~"), keys("key+1&x=y~ rest"));
    assertEquals(List.of("a", "a"), keys("a\na"));
  }

  @Test
  void skipsEmptyLinesAndFieldsThatAreNotKeys() {
    assertEquals(List.of(), keys(""));
    assertEquals(List.of(), keys("\n\n  \n"));
    assertEquals(List.of("b"), keys("café x\nb"));
    assertEquals(List.of("ok"), keys("x".repeat(1025) + "\nok"));
    assertEquals(List.of("x".repeat(1024)), keys("x".repeat(1024)));
  }

  @Test
  void splitsFieldsAtUnicodeWhiteSpaceButLinesOnlyAtLineFeeds() {
    assertEquals(List.of("a"), keys(" a b"));
    assertEquals(List.of("a", "c"), keys("a\rb\nc"));
    assertEquals(List.of("a"), keys("a b"));
  }
}
