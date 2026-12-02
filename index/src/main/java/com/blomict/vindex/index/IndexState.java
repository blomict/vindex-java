package com.blomict.vindex.index;

import com.blomict.vindex.codec.MalformedEncodingException;
import com.blomict.vindex.codec.StrictBase64;
import com.blomict.vindex.codec.StrictDecimal;
import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.Rfc6962;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/**
 * An index state commitment ({@code c2sp.org/tlog-vindex-state@v1}): which part of the input log
 * the index covers, and the root of its prefix tree.
 *
 * @param inputOrigin the input log's checkpoint origin
 * @param from the first input log entry the index covers
 * @param inputSize the input log size indexed; entries {@code [from, inputSize)} are covered
 * @param inputRoot the input log's root hash at {@code inputSize}
 * @param mptRoot the root of the index's Merkle Patricia Trie
 */
public record IndexState(
    String inputOrigin, long from, long inputSize, Hash inputRoot, Hash mptRoot) {

  private static final String HEADER = "c2sp.org/tlog-vindex-state@v1";
  private static final Hash ZERO = Hash.of(new byte[Hash.SIZE]);

  /**
   * Parses and sanity-checks a state entry: exactly six lines, canonical encodings, {@code from <=
   * inputSize}, and roots that are consistent with the sizes.
   *
   * @param entry the output log entry
   * @return the state
   * @throws IndexVerificationException if the entry is malformed or its roots are impossible
   */
  public static IndexState parse(byte[] entry) {
    String text = new String(entry, StandardCharsets.ISO_8859_1);
    if (!text.endsWith("\n")) {
      throw malformed("does not end with a newline");
    }
    List<String> lines = new ArrayList<>();
    for (int start = 0; start < text.length(); ) {
      int end = text.indexOf('\n', start);
      lines.add(text.substring(start, end));
      start = end + 1;
    }
    if (lines.size() != 6 || !lines.get(0).equals(HEADER)) {
      throw malformed("is not six lines with the tlog-vindex-state@v1 header");
    }
    String origin = field(lines.get(1), "input-origin ");
    if (origin.isEmpty()
        || origin.startsWith(" ")
        || origin.endsWith(" ")
        || !origin.chars().allMatch(c -> c >= 0x20 && c <= 0x7e)) {
      throw malformed("has an input-origin that is not trimmed printable ASCII");
    }
    long from = decimal(field(lines.get(2), "from "));
    long inputSize = decimal(field(lines.get(3), "input-size "));
    if (from > inputSize) {
      throw malformed("has from beyond input-size");
    }
    Hash inputRoot = hash(field(lines.get(4), "input-root "));
    Hash mptRoot = hash(field(lines.get(5), "mpt-root "));
    // Checks from the Go reference client: the roots must be possible for the sizes.
    if (inputSize == 0 && !inputRoot.equals(Rfc6962.EMPTY_ROOT)) {
      throw malformed("has a non-empty input-root for an empty input log");
    }
    if (inputSize > 0 && inputRoot.equals(ZERO)) {
      throw malformed("has an all-zero input-root");
    }
    if (inputSize == from && !mptRoot.equals(Mpt.EMPTY)) {
      throw malformed("has a non-empty MPT for an empty range");
    }
    return new IndexState(origin, from, inputSize, inputRoot, mptRoot);
  }

  private static String field(String line, String prefix) {
    if (!line.startsWith(prefix)) {
      throw malformed("lacks the " + prefix.strip() + " line");
    }
    return line.substring(prefix.length());
  }

  /** A canonical decimal up to 2^63 - 1, the largest tree size this library accepts anywhere. */
  static long decimal(String text) {
    long value;
    try {
      value = StrictDecimal.parseUnsigned(text);
    } catch (MalformedEncodingException e) {
      throw new IndexVerificationException("index response has a malformed decimal", e);
    }
    if (value < 0) {
      throw new IndexVerificationException("index response has a number above 2^63 - 1");
    }
    return value;
  }

  static Hash hash(String text) {
    try {
      return Hash.of(StrictBase64.decodeFixed(text, Hash.SIZE));
    } catch (MalformedEncodingException e) {
      throw new IndexVerificationException(
          "index response has a hash that is not 32 bytes of canonical base64", e);
    }
  }

  private static IndexVerificationException malformed(String problem) {
    return new IndexVerificationException("index state entry " + problem);
  }
}
