package com.blomict.vindex.index;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class CanonicalKeyTest {

  @ParameterizedTest
  @ValueSource(strings = {"a", "!", "~", "golang.org/x/!text", "com.example.mail.", "a+b%c?d&e=f#"})
  void acceptsPrintableAscii(String key) {
    assertTrue(CanonicalKey.isValid(key));
  }

  @ParameterizedTest
  @ValueSource(strings = {"", "a b", "a\tb", "a\u007fb", "a\u0000", "café", "—"})
  void rejectsEverythingElse(String key) {
    assertFalse(CanonicalKey.isValid(key));
  }

  @Test
  void limitsLengthTo1024() {
    assertTrue(CanonicalKey.isValid("x".repeat(1024)));
    assertFalse(CanonicalKey.isValid("x".repeat(1025)));
  }
}
