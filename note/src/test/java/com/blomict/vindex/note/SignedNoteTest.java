package com.blomict.vindex.note;

import static com.blomict.vindex.note.TestNotes.utf8;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotSame;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.util.Arrays;
import java.util.HexFormat;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

class SignedNoteTest {

  /** A well-formed signature line: key ID 0x01020304 and one signature byte. */
  private static final String SIG = "— example.com/a AQIDBAU=\n";

  private static final String QUASIMODO =
      """
      Ognuno sta solo sul cuor della terra
      trafitto da un raggio di sole:

      ed è subito sera.

      — quasimodo.example/salvatore \
      NnugSzTjtVAewIS+Z/iJhUPeFDkO/5QQ2i5ddnGITLlC+EhfLW9oJKONrMouFSQU0xMcXxj99ihAQwaqP3ZekRwNtIc=
      """;

  @Test
  void parsesTheSignedNoteSpecExample() {
    SignedNote note = SignedNote.parse(utf8(QUASIMODO));
    assertEquals(
        "Ognuno sta solo sul cuor della terra\ntrafitto da un raggio di sole:\n\ned è subito sera.\n",
        note.text());
    assertEquals(1, note.signatures().size());
    NoteSignature signature = note.signatures().get(0);
    assertEquals("quasimodo.example/salvatore", signature.keyName());
    assertEquals(0x367ba04b, signature.keyId());
    assertEquals(64, signature.signature().length);
    assertArrayEquals(utf8(note.text()), note.textBytes());
  }

  @Test
  void theLastEmptyLineSeparatesTextFromSignatures() {
    // An empty line between signature lines makes the first one part of the text, exactly as in
    // the Go implementation.
    SignedNote note = SignedNote.parse(utf8("text\n\n" + SIG + "\n— example.com/b AQIDBAU=\n"));
    assertEquals("text\n\n" + SIG, note.text());
    assertEquals(List.of("example.com/b"), names(note));
  }

  @Test
  void acceptsMinimalAndUnusualText() {
    assertEquals("\n", SignedNote.parse(utf8("\n\n" + SIG)).text());
    String text =
        "DEL"
            + (char) 0x7F
            + ", no-break space"
            + (char) 0xA0
            + ", NEL"
            + (char) 0x85
            + ", BOM"
            + (char) 0xFEFF
            + ", replacement character"
            + (char) 0xFFFD
            + "\n";
    assertEquals(text, SignedNote.parse(utf8(text + "\n" + SIG)).text());
  }

  @Test
  void keepsSignaturesInOrderAndAllowsSharedNamesOrIds() {
    SignedNote note =
        SignedNote.parse(
            utf8(
                "text\n\n"
                    + SIG
                    + "— example.com/a AQIEBgc=\n" // same name, key ID 0x01020406
                    + "— example.com/b AQIDBAU=\n")); // same key ID, different name
    assertEquals(List.of("example.com/a", "example.com/a", "example.com/b"), names(note));
    assertEquals(0x01020406, note.signatures().get(1).keyId());
    assertArrayEquals(new byte[] {7}, note.signatures().get(1).signature());
  }

  static Stream<Arguments> malformedNotes() {
    return Stream.of(
        malformed("text\n" + SIG, "no empty line"),
        malformed("text\n\n", "no signatures"),
        malformed("text\n\n" + SIG.strip(), "does not end with a newline"),
        malformed("text\n\n- example.com/a AQIDBAU=\n", "em dash"),
        malformed("text\n\n—example.com/a AQIDBAU=\n", "em dash"),
        malformed("text\n\n— example.com/a\n", "no signature after the key name"),
        malformed("text\n\n—  AQIDBAU=\n", "invalid key name"),
        malformed("text\n\n— a+b AQIDBAU=\n", "invalid key name"),
        malformed("text\n\n— a" + (char) 0xA0 + "b AQIDBAU=\n", "invalid key name"),
        malformed("text\n\n— a" + (char) 0x3000 + "b AQIDBAU=\n", "invalid key name"),
        malformed("text\n\n— example.com/a \n", "shorter than 5 bytes"),
        malformed("text\n\n— example.com/a AQIDBA==\n", "shorter than 5 bytes"),
        malformed("text\n\n— example.com/a AQIDBAV=\n", "not canonical base64"),
        malformed("text\n\n— example.com/a AQIDBAU\n", "not canonical base64"),
        malformed("text\n\n— example.com/a  AQIDBAU=\n", "not canonical base64"),
        malformed("text\n\n— example.com/a AQIDBAU= \n", "not canonical base64"),
        malformed("text\n\n— example.com/a AQID-AU=\n", "not canonical base64"),
        malformed("text\r\n\r\n" + SIG, "control character at index 4"),
        malformed("text\t\n\n" + SIG, "control character"),
        malformed("text\u0000\n\n" + SIG, "control character"),
        malformed("text\u001f\n\n" + SIG, "control character"),
        malformed("text\n\n" + SIG + SIG, "same key name and key ID"));
  }

  private static Arguments malformed(String note, String expectedMessage) {
    return Arguments.of(utf8(note), expectedMessage);
  }

  static Stream<Arguments> invalidUtf8() {
    return Stream.of("80", "c0af", "c1bf", "eda080", "edbfbf", "f4908080", "f8888080", "e280", "ff")
        .map(hex -> Arguments.of(HexFormat.of().parseHex(hex)));
  }

  @ParameterizedTest
  @MethodSource("malformedNotes")
  void rejectsMalformedNotes(byte[] note, String expectedMessage) {
    MalformedNoteException e =
        assertThrows(MalformedNoteException.class, () -> SignedNote.parse(note));
    TestNotes.assertMessageContains(e, expectedMessage);
  }

  @ParameterizedTest
  @MethodSource("invalidUtf8")
  void rejectsInvalidUtf8AnywhereInTheNote(byte[] bad) {
    for (String[] parts :
        new String[][] {{"te", "xt\n\n" + SIG}, {"text\n\n— example.com/", " AQIDBAU=\n"}}) {
      byte[] note = concat(utf8(parts[0]), bad, utf8(parts[1]));
      MalformedNoteException e =
          assertThrows(MalformedNoteException.class, () -> SignedNote.parse(note));
      assertEquals("note is not valid UTF-8", e.getMessage());
    }
  }

  @Test
  void acceptsUpToMaxSignatures() {
    StringBuilder note = new StringBuilder("text\n\n");
    for (int i = 0; i < SignedNote.MAX_SIGNATURES; i++) {
      note.append("— example.com/").append(i).append(" AQIDBAU=\n");
    }
    assertEquals(
        SignedNote.MAX_SIGNATURES, SignedNote.parse(utf8(note.toString())).signatures().size());
    note.append("— example.com/one-too-many AQIDBAU=\n");
    MalformedNoteException e =
        assertThrows(MalformedNoteException.class, () -> SignedNote.parse(utf8(note.toString())));
    assertEquals("note has more than 100 signatures", e.getMessage());
  }

  @Test
  void acceptsNotesUpToMaxSize() {
    byte[] suffix = utf8("\n\n" + SIG);
    byte[] note = new byte[SignedNote.MAX_SIZE];
    Arrays.fill(note, (byte) 'a');
    System.arraycopy(suffix, 0, note, note.length - suffix.length, suffix.length);
    assertEquals(1, SignedNote.parse(note).signatures().size());

    byte[] tooLarge = new byte[SignedNote.MAX_SIZE + 1];
    Arrays.fill(tooLarge, (byte) 'a');
    System.arraycopy(suffix, 0, tooLarge, tooLarge.length - suffix.length, suffix.length);
    MalformedNoteException e =
        assertThrows(MalformedNoteException.class, () -> SignedNote.parse(tooLarge));
    assertEquals("note is larger than 1048576 bytes", e.getMessage());
  }

  @Test
  void messagesNeverEchoTheInput() {
    for (String note :
        List.of(
            "SECRET\n\n— SECRET+ AQIDBAU=\n",
            "SECRET\n\n— SECRET SECRET==\n",
            "SECRET\n\nSECRET\n")) {
      MalformedNoteException e =
          assertThrows(MalformedNoteException.class, () -> SignedNote.parse(utf8(note)));
      for (Throwable t = e; t != null; t = t.getCause()) {
        String message = String.valueOf(t.getMessage());
        assertFalse(message.contains("SECRET"), message);
      }
    }
  }

  @Test
  void signaturesAreCopiedAndTheListIsUnmodifiable() {
    SignedNote note = SignedNote.parse(utf8("text\n\n" + SIG));
    NoteSignature signature = note.signatures().get(0);
    assertNotSame(signature.signature(), signature.signature());
    signature.signature()[0] = 9;
    assertArrayEquals(new byte[] {5}, signature.signature());
    assertThrows(UnsupportedOperationException.class, () -> note.signatures().clear());
  }

  private static List<String> names(SignedNote note) {
    return note.signatures().stream().map(NoteSignature::keyName).toList();
  }

  private static byte[] concat(byte[]... parts) {
    int length = 0;
    for (byte[] part : parts) {
      length += part.length;
    }
    byte[] result = new byte[length];
    int offset = 0;
    for (byte[] part : parts) {
      System.arraycopy(part, 0, result, offset, part.length);
      offset += part.length;
    }
    return result;
  }
}
