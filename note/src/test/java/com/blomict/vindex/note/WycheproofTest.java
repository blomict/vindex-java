package com.blomict.vindex.note;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import org.junit.jupiter.api.Test;

/**
 * Runs the Wycheproof Ed25519 and ML-DSA-44 verification vectors through the same code path that
 * note verification uses, and checks each verdict against both Wycheproof's expected result and the
 * verdict of Go's standard library, as recorded by tools/notegen.
 */
class WycheproofTest {

  @Test
  void ed25519() {
    Map<String, Integer> counts = run("wycheproof-ed25519.txt", SignatureType.ED25519);
    // Wycheproof lets "acceptable" cases go either way; the JDK must decide them as Go does.
    assertEquals(Map.of("acceptable", 29, "invalid", 64, "valid", 117), counts);
  }

  @Test
  void mlDsa44() {
    Map<String, Integer> counts =
        run("wycheproof-mldsa44.txt", SignatureType.COSIGNATURE_ML_DSA_44);
    assertEquals(Map.of("invalid", 98, "valid", 75), counts);
  }

  private static Map<String, Integer> run(String resource, SignatureType type) {
    Map<String, Integer> counts = new TreeMap<>();
    List<String> disagreements = new ArrayList<>();
    for (String line : TestNotes.resourceLines(resource)) {
      if (line.startsWith("#")) {
        continue;
      }
      String[] f = line.split(" ", -1);
      assertEquals(6, f.length, line);
      String expected = f[4];
      boolean goAccepts = f[5].equals("valid");
      boolean javaAccepts = verify(type, hex(f[1]), hex(f[2]), hex(f[3]));
      boolean ok =
          javaAccepts == goAccepts
              && (expected.equals("acceptable") || javaAccepts == expected.equals("valid"));
      if (!ok) {
        disagreements.add("tcId " + f[0] + ": wycheproof " + expected + ", go " + f[5]);
      }
      counts.merge(expected, 1, Integer::sum);
    }
    assertEquals(List.of(), disagreements);
    return counts;
  }

  private static boolean verify(SignatureType type, byte[] publicKey, byte[] message, byte[] sig) {
    VerifierKey key;
    try {
      key = VerifierKey.of("wycheproof", type, publicKey);
    } catch (IllegalArgumentException e) {
      return false; // a key of the wrong length can verify nothing
    }
    return Signatures.verify(type, key.jcaKey(), message, sig, 0, sig.length);
  }

  private static byte[] hex(String s) {
    return s.equals("-") ? new byte[0] : HexFormat.of().parseHex(s);
  }
}
