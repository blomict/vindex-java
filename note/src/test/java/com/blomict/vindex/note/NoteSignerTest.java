package com.blomict.vindex.note;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.List;
import org.junit.jupiter.api.Test;

class NoteSignerTest {

  private static final String NAME = "example.com/audit-input";

  /** The seed tools/auditgen derives for its input log key. */
  private static byte[] seed() throws NoSuchAlgorithmException {
    return MessageDigest.getInstance("SHA-256")
        .digest(("vindex-java/auditgen " + NAME).getBytes(StandardCharsets.US_ASCII));
  }

  /** A checkpoint signed by Go's golang.org/x/mod/sumdb/note with that key. */
  @Test
  void signsExactlyAsGo() throws NoSuchAlgorithmException {
    NoteSigner signer = NoteSigner.of(NAME, seed());
    assertEquals(
        "example.com/audit-input+cbf60be0+AUXRK7uqJ2qoQhUoOcBa1DCRjdWZ+VoRGhTPdqqbLP57",
        signer.verifierKey().toString());
    String text = "example.com/audit-input\n1000\n19T8AgUPYyV+aKWVOE/OpvX+RNr2x8+XFOZCJLPazOg=\n";
    String expected =
        text
            + "\n— example.com/audit-input y/YL4GjqViwfKfyQAJFs8BXxPPa6IKxWEyiqmCjxI1nzb28qWL663J4"
            + "snLYpXSZ+uDOB9TMlJndeVYYMn4vFlFbPNgk=\n";
    assertArrayEquals(expected.getBytes(StandardCharsets.UTF_8), signer.sign(text));
  }

  @Test
  void roundTripsTheGoPrivateKeyEncoding() throws NoSuchAlgorithmException {
    NoteSigner signer = NoteSigner.of(NAME, seed());
    String encoded = signer.encodedPrivateKey();
    assertEquals(true, encoded.startsWith("PRIVATE+KEY+example.com/audit-input+cbf60be0+A"));
    NoteSigner parsed = NoteSigner.parse(encoded + "\n");
    assertEquals(signer.verifierKey(), parsed.verifierKey());
    assertArrayEquals(signer.sign("a\n"), parsed.sign("a\n"));
  }

  @Test
  void generatesKeysWhoseSignaturesVerify() {
    NoteSigner signer = NoteSigner.generate("example.com/log");
    VerifiedNote note =
        NoteVerifier.of(List.of(signer.verifierKey()))
            .verify(SignedNote.parse(signer.sign("hello\nworld\n")));
    assertEquals("hello\nworld\n", note.text());
    assertEquals(
        false, NoteSigner.generate("example.com/log").verifierKey().equals(signer.verifierKey()));
  }

  @Test
  void rejectsMalformedPrivateKeys() throws NoSuchAlgorithmException {
    String good = NoteSigner.of(NAME, seed()).encodedPrivateKey();
    String other = NoteSigner.of("example.com/other", seed()).encodedPrivateKey();
    String otherId = other.split("\\+", -1)[4];
    for (String bad :
        List.of(
            "",
            "PRIVATE+KEY",
            good.replace("PRIVATE+KEY+", "PUBLIC+KEY+"),
            "PRIVATE+KEY+name-only",
            good.substring(0, good.length() - 2),
            good.replace("+cbf60be0+", "+" + otherId + "+"),
            "PRIVATE+KEY+" + NAME + "+cbf60be0+AQID",
            "PRIVATE+KEY+" + NAME + "+cbf60be0+" + "B".repeat(43) + "=")) {
      assertThrows(IllegalArgumentException.class, () -> NoteSigner.parse(bad), bad);
    }
  }

  @Test
  void rejectsInvalidNamesSeedsAndTexts() throws NoSuchAlgorithmException {
    assertThrows(IllegalArgumentException.class, () -> NoteSigner.of("a b", new byte[32]));
    assertThrows(IllegalArgumentException.class, () -> NoteSigner.of(NAME, new byte[31]));
    NoteSigner signer = NoteSigner.of(NAME, seed());
    for (String text : List.of("", "no newline", "a\n\nb\n")) {
      assertThrows(IllegalArgumentException.class, () -> signer.sign(text), text);
    }
  }
}
