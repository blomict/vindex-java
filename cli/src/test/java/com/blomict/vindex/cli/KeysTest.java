package com.blomict.vindex.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

class KeysTest {

  private static final String LOG =
      "android.transparency.goog/mainline/modules/2026/1+1a8e4064+AfwnHm59rNQTJICchMd7a2W5PQa7nC5h2gTEfq3fhCEI";
  private static final String WITNESS =
      "witness.navigli.sunlight.geomys.org+a3e00fe2+BNy/co4C1Hn1p+INwJrfUlgz7W55dSZReusH/GhUhJ/G";

  @Test
  void parsesLogAndWitnessKeysAndSkipsBlankLines() {
    Keys keys = Keys.parse(utf8("log " + LOG + "\n\n   \nwitness " + WITNESS + "\n"));
    assertEquals(LOG, keys.logKeys().get(0).toString());
    assertEquals(WITNESS, keys.witnessKeys().get(0).toString());
  }

  @Test
  void rejectsUnknownLines() {
    assertThrows(IllegalArgumentException.class, () -> Keys.parse(utf8("monitor " + LOG + "\n")));
  }

  private static byte[] utf8(String s) {
    return s.getBytes(StandardCharsets.UTF_8);
  }
}
