package com.blomict.vindex.tiles;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Decoding of c2sp.org/tlog-tiles entry bundles: a sequence of entries, each prefixed with its
 * length as a big-endian uint16.
 */
final class EntryBundle {

  private EntryBundle() {}

  /**
   * Decodes a bundle that must hold exactly {@code count} entries and nothing else.
   *
   * @throws InvalidTileException if the bundle is truncated, has trailing bytes or has a different
   *     number of entries
   */
  static List<byte[]> decode(byte[] bundle, int count) throws InvalidTileException {
    List<byte[]> entries = new ArrayList<>(count);
    int offset = 0;
    while (offset < bundle.length) {
      if (entries.size() == count) {
        throw new InvalidTileException("entry bundle has more than " + count + " entries");
      }
      if (bundle.length - offset < 2) {
        throw new InvalidTileException("entry bundle ends inside a length prefix");
      }
      int length = ((bundle[offset] & 0xff) << 8) | (bundle[offset + 1] & 0xff);
      offset += 2;
      if (bundle.length - offset < length) {
        throw new InvalidTileException("entry bundle ends inside an entry");
      }
      entries.add(Arrays.copyOfRange(bundle, offset, offset + length));
      offset += length;
    }
    if (entries.size() != count) {
      throw new InvalidTileException(
          "entry bundle has the wrong number of entries: expected "
              + count
              + ", got "
              + entries.size());
    }
    return entries;
  }
}
