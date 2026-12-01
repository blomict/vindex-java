package com.blomict.vindex.tiles;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Set;
import java.util.TreeSet;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class TileIdTest {

  @Test
  void encodesPathsExactlyAsGo() {
    int count = 0;
    for (String line : TestLogs.resourceLines("go-tile-vectors.txt")) {
      String[] f = line.split(" ", -1);
      if (!f[0].equals("path")) {
        continue;
      }
      TileId tile =
          new TileId(Integer.parseInt(f[1]), Long.parseLong(f[2]), Integer.parseInt(f[3]));
      assertEquals(f[4], tile.path());
      assertEquals(tile, TileId.parse(f[4]));
      count++;
    }
    assertEquals(5 * 9 * 4, count);
  }

  @Test
  void parsesPathsAsGoDoesExceptWhereTheSpecIsStricter() {
    Set<String> disagreements = new TreeSet<>();
    int count = 0;
    for (String line : TestLogs.resourceLines("go-tile-vectors.txt")) {
      String[] f = line.split(" ", -1);
      if (!f[0].equals("parse")) {
        continue;
      }
      count++;
      String java;
      try {
        TileId tile = TileId.parse(f[1]);
        java = "ok " + tile.level() + " " + tile.index() + " " + tile.width();
      } catch (IllegalArgumentException e) {
        java = "error";
      }
      String go = line.substring(("parse " + f[1] + " ").length());
      if (!java.equals(go)) {
        disagreements.add(f[1]);
      }
    }
    assertEquals(43, count);
    // Go accepts levels above 63, which the spec forbids, and the legacy tile/data/ form of entry
    // bundle paths from the Go checksum database.
    assertEquals(Set.of("tile/64/000", "tile/9999999999/000", "tile/data/000"), disagreements);
  }

  @Test
  void encodesTheSpecExample() {
    assertEquals("tile/0/x001/x234/067", TileId.hashes(0, 1234067, 256).path());
    assertEquals("tile/entries/x001/x234/067.p/5", TileId.entries(1234067, 5).path());
    assertEquals("tile/2/000.p/1", TileId.hashes(2, 0, 1).toString());
  }

  @Test
  void describesTiles() {
    TileId partial = TileId.entries(7, 112);
    assertTrue(partial.isEntryBundle());
    assertTrue(partial.isPartial());
    assertEquals(TileId.entries(7, 256), partial.full());
    assertFalse(partial.full().isPartial());
    TileId tile = TileId.hashes(3, 7, 256);
    assertFalse(tile.isEntryBundle());
    assertEquals(tile, tile.full());
  }

  @ParameterizedTest
  @CsvSource({"-2, 0, 1", "64, 0, 1", "0, -1, 1", "0, 0, 0", "0, 0, 257"})
  void rejectsInvalidCoordinates(int level, long index, int width) {
    assertThrows(IllegalArgumentException.class, () -> new TileId(level, index, width));
  }

  @Test
  void hashesRejectsTheEntriesLevel() {
    assertThrows(IllegalArgumentException.class, () -> TileId.hashes(TileId.ENTRIES, 0, 1));
  }

  @Test
  void parseErrorsNeverEchoThePath() {
    IllegalArgumentException e =
        assertThrows(IllegalArgumentException.class, () -> TileId.parse("tile/SECRET/000"));
    assertEquals("not a canonical c2sp.org/tlog-tiles path", e.getMessage());
  }
}
