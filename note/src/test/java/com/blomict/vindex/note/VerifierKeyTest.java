package com.blomict.vindex.note;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Base64;
import java.util.HexFormat;
import java.util.LinkedHashSet;
import java.util.Objects;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class VerifierKeyTest {

  private static final String SPEC_VKEY =
      "example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k";

  @Test
  void parsesTheSignedNoteSpecExample() {
    VerifierKey key = VerifierKey.parse(SPEC_VKEY);
    assertEquals("example.com/foo", key.name());
    assertEquals(0x530d903a, key.keyId());
    assertEquals(SignatureType.ED25519, key.type());
    assertEquals(32, key.publicKey().length);
    assertEquals(SPEC_VKEY, key.toString());
  }

  @Test
  void computesTheSameKeyIdsAsGoForEveryType() {
    Set<String> vkeys = new LinkedHashSet<>();
    TestNotes.GoCase.load().forEach(c -> vkeys.addAll(c.trusted()));
    Set<SignatureType> types = new LinkedHashSet<>();
    for (String vkey : vkeys) {
      VerifierKey parsed = VerifierKey.parse(vkey);
      // of() recomputes the key ID from scratch, and toString re-encodes it.
      VerifierKey rebuilt = VerifierKey.of(parsed.name(), parsed.type(), parsed.publicKey());
      assertEquals(parsed.keyId(), rebuilt.keyId());
      assertEquals(vkey, rebuilt.toString());
      types.add(parsed.type());
    }
    assertEquals(Set.of(SignatureType.values()), types);
  }

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      quoteCharacter = '"',
      value = {
        "example.com/foo|verifier key must have three '+'-separated parts",
        "example.com/foo+530d903a|verifier key must have three '+'-separated parts",
        "+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k|key name must be non-empty",
        "example.com/foo+530D903A+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k|8 lowercase hex",
        "example.com/foo+530d903+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k|8 lowercase hex",
        "example.com/foo+530d903a0+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k|8 lowercase hex",
        "example.com/foo+530d903g+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k|8 lowercase hex",
        "example.com/foo+-30d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k|8 lowercase hex",
        "example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2!|malformed base64",
        "example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3R==|malformed base64",
        "example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k=|malformed base64",
        "example.com/foo+530d903a+|no key material",
        "example.com/foo+530d903b+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k|does not match",
        "example.com/foo+530d903a+AukyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k|unsupported",
        "example.com/foo+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3Q==|must be 32 bytes",
        "a b+530d903a+AekyeRrm56hApGFkyQR4ZCbV54Id2LKaANYcrnKv3U2k|key name must be non-empty",
      })
  void rejectsMalformedVerifierKeys(String vkey, String expectedMessage) {
    IllegalArgumentException e =
        assertThrows(IllegalArgumentException.class, () -> VerifierKey.parse(vkey));
    TestNotes.assertMessageContains(e, expectedMessage);
  }

  @Test
  void rejectsUnassignedAndUnsupportedTypes() {
    byte[] key = new byte[33];
    for (int id = 0; id < 256; id++) {
      key[0] = (byte) id;
      SignatureType type = SignatureType.fromId((byte) id);
      if (id == 0x01 || id == 0x04 || id == 0x06) {
        assertEquals(id, Objects.requireNonNull(type).id() & 0xff);
      } else {
        assertNull(type);
        String vkey = "example.com/foo+00000000+" + Base64.getEncoder().encodeToString(key);
        IllegalArgumentException e =
            assertThrows(IllegalArgumentException.class, () -> VerifierKey.parse(vkey));
        TestNotes.assertMessageContains(e, "unsupported signature type");
      }
    }
  }

  @Test
  void checksPublicKeyLengthsForEveryType() {
    for (SignatureType type : SignatureType.values()) {
      for (int length : new int[] {0, type.publicKeyLength() - 1, type.publicKeyLength() + 1}) {
        byte[] key = new byte[length];
        assertThrows(
            IllegalArgumentException.class, () -> VerifierKey.of("example.com/k", type, key));
      }
      assertEquals(
          type.publicKeyLength(),
          VerifierKey.of("example.com/k", type, new byte[type.publicKeyLength()])
              .publicKey()
              .length);
    }
  }

  @Test
  void limitsCosignerNamesTo255BytesButNotLogKeyNames() {
    String longName = "a".repeat(256);
    assertEquals(longName, VerifierKey.of(longName, SignatureType.ED25519, new byte[32]).name());
    for (SignatureType type :
        new SignatureType[] {
          SignatureType.COSIGNATURE_ED25519, SignatureType.COSIGNATURE_ML_DSA_44
        }) {
      byte[] key = new byte[type.publicKeyLength()];
      IllegalArgumentException e =
          assertThrows(IllegalArgumentException.class, () -> VerifierKey.of(longName, type, key));
      TestNotes.assertMessageContains(e, "1 to 255 bytes");
      assertEquals(255, VerifierKey.of("a".repeat(255), type, key).name().length());
    }
  }

  @Test
  void keyIdBindsTheSignatureType() {
    byte[] raw = VerifierKey.parse(SPEC_VKEY).publicKey();
    VerifierKey log = VerifierKey.of("example.com/foo", SignatureType.ED25519, raw);
    VerifierKey cosigner =
        VerifierKey.of("example.com/foo", SignatureType.COSIGNATURE_ED25519, raw);
    assertNotEquals(log.keyId(), cosigner.keyId());
    assertNotEquals(log, cosigner);
  }

  @Test
  void equalityAndDefensiveCopies() {
    VerifierKey a = VerifierKey.parse(SPEC_VKEY);
    VerifierKey b = VerifierKey.parse(SPEC_VKEY);
    assertEquals(a, b);
    assertEquals(a.hashCode(), b.hashCode());
    assertFalse(a.equals(SPEC_VKEY));
    byte[] raw = a.publicKey();
    assertNotEquals(a, VerifierKey.of("example.com/bar", SignatureType.ED25519, raw));
    raw[0] ^= 1;
    assertNotEquals(a, VerifierKey.of("example.com/foo", SignatureType.ED25519, raw));
    assertArrayEquals(b.publicKey(), a.publicKey());
    assertNotSame(a.publicKey(), a.publicKey());
    // of() copies its input.
    byte[] input = HexFormat.of().parseHex("00".repeat(32));
    VerifierKey key = VerifierKey.of("example.com/k", SignatureType.ED25519, input);
    input[0] = 1;
    assertEquals(0, key.publicKey()[0]);
  }
}
