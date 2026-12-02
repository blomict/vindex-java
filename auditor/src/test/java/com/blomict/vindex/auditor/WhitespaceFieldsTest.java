package com.blomict.vindex.auditor;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;

/** The mapping function against Go's bytes.Fields, on vectors and exhaustively. */
class WhitespaceFieldsTest {

  private static final WhitespaceFields FIELDS = new WhitespaceFields();

  private static List<String> vectorLines() {
    return AuditLogs.text("map-vectors.txt").lines().filter(l -> !l.startsWith("#")).toList();
  }

  /** The code points for which Go's unicode.IsSpace is true. */
  private static Set<Integer> goSpaces() {
    String line = vectorLines().get(0);
    assertTrue(line.startsWith("spaces "));
    Set<Integer> spaces = new HashSet<>();
    for (String hex : line.substring("spaces ".length()).split(",", -1)) {
      spaces.add(Integer.parseInt(hex, 16));
    }
    return spaces;
  }

  private static Set<String> keys(byte[] entry) {
    return new TreeSet<>(FIELDS.keys(entry));
  }

  @Test
  void agreesWithGoOnEveryVector() {
    List<String> lines = vectorLines().subList(1, vectorLines().size());
    assertTrue(lines.size() > 230, "vector count");
    for (String line : lines) {
      String[] fields = line.split(" ", -1);
      byte[] entry = Base64.getDecoder().decode(fields[0]);
      Set<String> expected = new TreeSet<>(Arrays.asList(fields).subList(1, fields.length));
      assertEquals(expected, keys(entry), line);
    }
  }

  @Test
  void splitsAtExactlyGosWhiteSpaceForEveryCodePoint() {
    Set<Integer> spaces = goSpaces();
    assertEquals(25, spaces.size());
    for (int codePoint = 0; codePoint <= Character.MAX_CODE_POINT; codePoint++) {
      if (Character.getType(codePoint) == Character.SURROGATE) {
        continue;
      }
      int cp = codePoint;
      String separator = new String(Character.toChars(cp));
      byte[] entry = ("a" + separator + "b").getBytes(StandardCharsets.UTF_8);
      Set<String> expected;
      if (spaces.contains(cp)) {
        expected = Set.of("a", "b");
      } else if (cp >= 0x21 && cp <= 0x7e) {
        expected = Set.of("a" + separator + "b");
      } else {
        expected = Set.of();
      }
      assertEquals(expected, keys(entry), () -> "U+" + Integer.toHexString(cp));
    }
  }

  /**
   * Every one-, two- and three-byte sequence after an ASCII byte: white space is found exactly
   * where the bytes start with the UTF-8 encoding of a white space character, as the JDK encodes
   * it. Overlong forms, surrogates, stray continuation bytes and truncated sequences never are.
   */
  @Test
  void findsWhiteSpaceOnlyInItsValidEncodingForEveryByteSequence() {
    Set<Integer> spaces = goSpaces();
    List<byte[]> encodings =
        spaces.stream()
            .map(cp -> new String(Character.toChars(cp)).getBytes(StandardCharsets.UTF_8))
            .toList();
    byte[] entry = new byte[4];
    entry[0] = 'x';
    for (int length = 1; length <= 3; length++) {
      byte[] sequence = Arrays.copyOf(entry, 1 + length);
      for (int bits = 0; bits < 1 << (8 * length); bits++) {
        for (int j = 0; j < length; j++) {
          sequence[1 + j] = (byte) (bits >>> (8 * (length - 1 - j)));
        }
        int expected = 0;
        for (byte[] encoding : encodings) {
          if (encoding.length <= length
              && Arrays.equals(sequence, 1, 1 + encoding.length, encoding, 0, encoding.length)) {
            expected = encoding.length;
          }
        }
        assertEquals(expected, WhitespaceFields.spaceAt(sequence, 1), Arrays.toString(sequence));
      }
    }
  }

  @Test
  void keepsOnlyFieldsThatAreCanonicalKeys() {
    ByteArrayOutputStream entry = new ByteArrayOutputStream();
    entry.writeBytes("ok".getBytes(StandardCharsets.US_ASCII));
    entry.write(' ');
    entry.writeBytes("y".repeat(1024).getBytes(StandardCharsets.US_ASCII));
    entry.write('\n');
    entry.writeBytes("z".repeat(1025).getBytes(StandardCharsets.US_ASCII));
    entry.write('\t');
    entry.writeBytes(new byte[] {'n', (byte) 0xc3, (byte) 0xa9});
    entry.write(' ');
    entry.writeBytes(new byte[] {'c', 0x7f});
    entry.write(' ');
    entry.writeBytes("ok".getBytes(StandardCharsets.US_ASCII));
    assertEquals(List.of("ok", "y".repeat(1024), "ok"), FIELDS.keys(entry.toByteArray()));
    assertEquals(List.of(), FIELDS.keys(new byte[0]));
    assertEquals(List.of(), FIELDS.keys(" \t\n".getBytes(StandardCharsets.US_ASCII)));
  }
}
