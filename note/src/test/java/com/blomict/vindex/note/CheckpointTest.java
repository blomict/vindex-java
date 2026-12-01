package com.blomict.vindex.note;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.blomict.vindex.merkle.Rfc6962;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

class CheckpointTest {

  private static final String ROOT = "CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=";
  private static final String EMPTY_ROOT = "47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=";
  private static final String SPEC = "example.com/behind-the-sofa\n20852163\n" + ROOT + "\n";

  @Test
  void parsesTheTlogCheckpointSpecExample() {
    Checkpoint checkpoint = Checkpoint.parse(SPEC);
    assertEquals("example.com/behind-the-sofa", checkpoint.origin());
    assertEquals(20852163L, checkpoint.size());
    assertEquals(ROOT, checkpoint.rootHash().toString());
    assertEquals(List.of(), checkpoint.extensionLines());
    assertEquals(SPEC, checkpoint.toString());
  }

  @Test
  void keepsExtensionLinesAndReproducesTheExactText() {
    String text = SPEC + "first extension\nsecond — extension\n";
    Checkpoint checkpoint = Checkpoint.parse(text);
    assertEquals(List.of("first extension", "second — extension"), checkpoint.extensionLines());
    assertEquals(text, checkpoint.toString());
    assertThrows(UnsupportedOperationException.class, () -> checkpoint.extensionLines().clear());
  }

  @Test
  void acceptsTheEmptyTreeOnlyWithTheEmptyRoot() {
    Checkpoint empty = Checkpoint.parse("example.com/log\n0\n" + EMPTY_ROOT + "\n");
    assertEquals(0, empty.size());
    assertEquals(Rfc6962.EMPTY_ROOT, empty.rootHash());
    MalformedNoteException e =
        assertThrows(
            MalformedNoteException.class,
            () -> Checkpoint.parse("example.com/log\n0\n" + ROOT + "\n"));
    assertEquals("checkpoint for an empty tree has the wrong root hash", e.getMessage());
    // Any non-empty size may have any root, including the empty one.
    assertEquals(1, Checkpoint.parse("example.com/log\n1\n" + EMPTY_ROOT + "\n").size());
  }

  @Test
  void acceptsTreeSizesUpToTwoToTheSixtyThreeMinusOne() {
    assertEquals(
        Long.MAX_VALUE,
        Checkpoint.parse("example.com/log\n9223372036854775807\n" + ROOT + "\n").size());
  }

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      quoteCharacter = '"',
      value = {
        "9223372036854775808|exceeds 2^63 - 1",
        "18446744073709551615|exceeds 2^63 - 1",
        "18446744073709551616|not a canonical decimal",
        "020852163|not a canonical decimal",
        "+20852163|not a canonical decimal",
        "-1|not a canonical decimal",
        "2085216 3|not a canonical decimal",
        "٢|not a canonical decimal",
      })
  void rejectsNonCanonicalOrOversizedTreeSizes(String size, String expectedMessage) {
    assertRejected("example.com/log\n" + size + "\n" + ROOT + "\n", expectedMessage);
  }

  @ParameterizedTest
  @ValueSource(
      strings = {
        "CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2J=", // non-zero unused bits
        "CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I", // missing padding
        "CsUYapGGPo4dkMgIAUqom_Xajj7h2fB2MPA3j2jxq2I=", // URL-safe alphabet
        "CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jx", // 30 bytes
        "CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2IA", // 33 bytes
        " CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=",
      })
  void rejectsRootHashesThatAreNotCanonical32ByteBase64(String root) {
    assertRejected("example.com/log\n1\n" + root + "\n", "root hash");
  }

  @ParameterizedTest
  @CsvSource(
      delimiter = '|',
      quoteCharacter = '"',
      value = {
        "example.com/log\\n1\\n" + ROOT + "|does not end with a newline",
        "example.com/log\\n1\\n|fewer than three lines",
        "example.com/log\\n|fewer than three lines",
        "\\n1\\n" + ROOT + "\\n|empty line",
        "example.com/log\\n\\n" + ROOT + "\\n|empty line",
        "example.com/log\\n1\\n" + ROOT + "\\n\\n|empty line",
        "example.com/log\\n1\\n" + ROOT + "\\next\\n\\next\\n|empty line",
        "example.com/a log\\n1\\n" + ROOT + "\\n|origin",
        "example.com/a+log\\n1\\n" + ROOT + "\\n|origin",
        "example.com/a" + (char) 0x00A0 + "log\\n1\\n" + ROOT + "\\n|origin",
      })
  void rejectsMalformedLayouts(String escaped, String expectedMessage) {
    assertRejected(escaped.replace("\\n", "\n"), expectedMessage);
  }

  @Test
  void limitsTheOriginTo255Bytes() {
    assertEquals(255, Checkpoint.parse("a".repeat(255) + "\n1\n" + ROOT + "\n").origin().length());
    assertRejected("a".repeat(256) + "\n1\n" + ROOT + "\n", "origin");
  }

  @Test
  void equality() {
    Checkpoint a = Checkpoint.parse(SPEC);
    assertEquals(a, Checkpoint.parse(SPEC));
    assertEquals(a.hashCode(), Checkpoint.parse(SPEC).hashCode());
    assertFalse(a.equals(SPEC));
    for (String other :
        List.of(
            "example.com/behind-the-couch\n20852163\n" + ROOT + "\n",
            "example.com/behind-the-sofa\n20852164\n" + ROOT + "\n",
            "example.com/behind-the-sofa\n20852163\n" + EMPTY_ROOT + "\n",
            SPEC + "extension\n")) {
      assertNotEquals(a, Checkpoint.parse(other));
    }
  }

  private static void assertRejected(String text, String expectedMessage) {
    MalformedNoteException e =
        assertThrows(MalformedNoteException.class, () -> Checkpoint.parse(text));
    TestNotes.assertMessageContains(e, expectedMessage);
  }
}
