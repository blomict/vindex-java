package com.blomict.vindex.auditor;

import com.blomict.vindex.index.CanonicalKey;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * The mapping function that files an entry under the first word of each line, implemented from this
 * prose definition (the {@code raw} profile of the spec's conformance harness):
 *
 * <blockquote>
 * Split the entry into lines at each line feed (0x0A). The keys of the entry are the first field of
 * each line, as split by Go's {@code bytes.Fields}, that is a canonical key.
 * </blockquote>
 *
 * <p>Fields are split at exactly the white space {@link WhitespaceFields} splits at. A line with no
 * fields, or whose first field is not a canonical key, adds no key.
 */
public final class FirstFieldPerLine implements MapFunction {

  /** Creates the mapping function; it has no state. */
  public FirstFieldPerLine() {}

  @Override
  public List<String> keys(byte[] entry) {
    List<String> keys = new ArrayList<>();
    int lineStart = 0;
    while (lineStart <= entry.length) {
      int lineEnd = lineStart;
      while (lineEnd < entry.length && entry[lineEnd] != '\n') {
        lineEnd++;
      }
      byte[] line = Arrays.copyOfRange(entry, lineStart, lineEnd);
      int start = 0;
      int space;
      while (start < line.length && (space = WhitespaceFields.spaceAt(line, start)) > 0) {
        start += space;
      }
      int end = start;
      while (end < line.length && WhitespaceFields.spaceAt(line, end) == 0) {
        end++;
      }
      String field = new String(line, start, end - start, StandardCharsets.ISO_8859_1);
      if (end > start && CanonicalKey.isValid(field)) {
        keys.add(field);
      }
      lineStart = lineEnd + 1;
    }
    return keys;
  }
}
