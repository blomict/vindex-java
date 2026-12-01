package com.blomict.vindex.tiles;

import com.blomict.vindex.codec.MalformedEncodingException;
import com.blomict.vindex.codec.StrictDecimal;

/**
 * Identifies a Merkle tree tile or an entry bundle of a c2sp.org/tlog-tiles log, and maps it to its
 * path: {@code tile/<L>/<N>[.p/<W>]} or {@code tile/entries/<N>[.p/<W>]}.
 *
 * @param level the tile level from 0 to 63, or {@link #ENTRIES} for an entry bundle
 * @param index the index of the tile within its level, from 0
 * @param width the number of hashes or entries, from 1 to {@value #FULL_WIDTH}; tiles narrower than
 *     that are partial
 */
public record TileId(int level, long index, int width) {

  /** The level used for entry bundles, as in the Go implementation. */
  public static final int ENTRIES = -1;

  /** The highest tile level the spec allows. */
  public static final int MAX_LEVEL = 63;

  /** The number of hashes in a full tile, and of entries in a full entry bundle. */
  public static final int FULL_WIDTH = 256;

  /** The size of each hash in a tile. */
  static final int HASH_SIZE = 32;

  /** Each path element below the level holds three decimal digits of the index. */
  private static final long PATH_BASE = 1000;

  /**
   * Validates the coordinates.
   *
   * @throws IllegalArgumentException if any coordinate is out of range
   */
  public TileId {
    if (level < ENTRIES || level > MAX_LEVEL) {
      throw new IllegalArgumentException("tile level must be from 0 to 63, or ENTRIES");
    }
    if (index < 0) {
      throw new IllegalArgumentException("tile index must not be negative");
    }
    if (width < 1 || width > FULL_WIDTH) {
      throw new IllegalArgumentException("tile width must be from 1 to 256");
    }
  }

  /**
   * Returns a Merkle tree tile.
   *
   * @param level the level, from 0 to 63
   * @param index the index within the level
   * @param width the width, from 1 to 256
   * @return the tile
   */
  public static TileId hashes(int level, long index, int width) {
    if (level == ENTRIES) {
      throw new IllegalArgumentException("tile level must be from 0 to 63");
    }
    return new TileId(level, index, width);
  }

  /**
   * Returns an entry bundle.
   *
   * @param index the bundle index
   * @param width the number of entries, from 1 to 256
   * @return the entry bundle
   */
  public static TileId entries(long index, int width) {
    return new TileId(ENTRIES, index, width);
  }

  /**
   * Whether this is an entry bundle rather than a tile of hashes.
   *
   * @return whether this is an entry bundle
   */
  public boolean isEntryBundle() {
    return level == ENTRIES;
  }

  /**
   * Whether this tile or bundle is partial, that is narrower than 256.
   *
   * @return whether this is partial
   */
  public boolean isPartial() {
    return width < FULL_WIDTH;
  }

  /**
   * Returns the full tile or bundle at the same position.
   *
   * @return the full-width tile
   */
  public TileId full() {
    return new TileId(level, index, FULL_WIDTH);
  }

  /**
   * Returns the path relative to the log prefix, such as {@code tile/0/x001/x234/067.p/112}.
   *
   * @return the path
   */
  public String path() {
    StringBuilder path = new StringBuilder("tile/");
    path.append(isEntryBundle() ? "entries" : Integer.toString(level)).append('/');
    // Index 1234067 is x001/x234/067: groups of three digits, all but the last prefixed with x.
    String digits = Long.toString(index);
    int groups = (digits.length() + 2) / 3;
    String padded = "0".repeat(groups * 3 - digits.length()) + digits;
    for (int g = 0; g < groups; g++) {
      if (g < groups - 1) {
        path.append('x');
      }
      path.append(padded, g * 3, g * 3 + 3);
      if (g < groups - 1) {
        path.append('/');
      }
    }
    if (isPartial()) {
      path.append(".p/").append(width);
    }
    return path.toString();
  }

  /**
   * Parses a tile or entry bundle path. Only the canonical form {@link #path()} produces is
   * accepted.
   *
   * <p>This is stricter than the Go implementation in two ways the spec requires: levels above 63
   * are rejected, and so is the legacy {@code tile/data/} form of entry bundle paths.
   *
   * @param path the path relative to the log prefix
   * @return the tile
   * @throws IllegalArgumentException if {@code path} is not a canonical tile path
   */
  public static TileId parse(String path) {
    String[] f = path.split("/", -1);
    if (f.length < 3 || !f[0].equals("tile")) {
      throw malformed();
    }
    int level = f[1].equals("entries") ? ENTRIES : (int) parseSmall(f[1], MAX_LEVEL);
    int end = f.length;
    int width = FULL_WIDTH;
    if (end >= 4 && f[end - 2].endsWith(".p")) {
      width = (int) parseSmall(f[end - 1], FULL_WIDTH - 1);
      f[end - 2] = f[end - 2].substring(0, f[end - 2].length() - 2);
      end--;
    }
    long index = 0;
    for (int i = 2; i < end; i++) {
      String group = f[i];
      if (i < end - 1) {
        if (!group.startsWith("x")) {
          throw malformed();
        }
        group = group.substring(1);
      }
      if (group.length() != 3 || !group.chars().allMatch(c -> c >= '0' && c <= '9')) {
        throw malformed();
      }
      try {
        index = Math.addExact(Math.multiplyExact(index, PATH_BASE), Integer.parseInt(group));
      } catch (ArithmeticException e) {
        throw malformed(); // beyond 2^63 - 1
      }
    }
    TileId tile;
    try {
      tile = new TileId(level, index, width);
    } catch (IllegalArgumentException e) {
      throw malformed();
    }
    // Rejects every other spelling of the same tile, such as x000/001 for 001.
    if (!tile.path().equals(path)) {
      throw malformed();
    }
    return tile;
  }

  @Override
  public String toString() {
    return path();
  }

  private static long parseSmall(String text, long max) {
    long value;
    try {
      value = StrictDecimal.parseUnsigned(text);
    } catch (MalformedEncodingException e) {
      throw malformed();
    }
    if (Long.compareUnsigned(value, max) > 0) {
      throw malformed();
    }
    return value;
  }

  private static IllegalArgumentException malformed() {
    return new IllegalArgumentException("not a canonical c2sp.org/tlog-tiles path");
  }
}
