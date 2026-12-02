package com.blomict.vindex.indexer;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.blomict.vindex.index.ValueLog;
import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.Rfc6962;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;

class KeyOccurrencesTest {

  @Test
  void hasTheCompactRangeAndRootOfEveryPrefix() {
    KeyOccurrences occurrences = new KeyOccurrences();
    List<Hash> roots = new ArrayList<>();
    ValueLog log = new ValueLog();
    for (long i = 0; i < 1100; i++) {
      long index = 3 * i + (i % 3);
      occurrences.append(index);
      log.append(index);
      roots.add(log.root());
    }
    for (int count = 1; count <= 1100; count++) {
      assertEquals(roots.get(count - 1), occurrences.root(count), "count " + count);
      List<Hash> range = occurrences.compactRange(count);
      assertEquals(Integer.bitCount(count), range.size());
      Hash folded = range.get(range.size() - 1);
      for (int j = range.size() - 2; j >= 0; j--) {
        folded = Rfc6962.nodeHash(range.get(j), folded);
      }
      assertEquals(roots.get(count - 1), folded);
    }
    assertEquals(List.of(), occurrences.compactRange(0));
  }

  @Test
  void countsOccurrencesBeforeACursor() {
    KeyOccurrences occurrences = new KeyOccurrences();
    for (long index : new long[] {2, 5, 9}) {
      occurrences.append(index);
    }
    long[] cursors = {0, 2, 3, 5, 6, 9, 10, Long.MAX_VALUE};
    int[] counts = {0, 0, 1, 1, 2, 2, 3, 3};
    for (int i = 0; i < cursors.length; i++) {
      assertEquals(counts[i], occurrences.countBefore(cursors[i]), "before " + cursors[i]);
    }
    assertEquals(3, occurrences.size());
    assertEquals(9, occurrences.get(2));
  }

  @Test
  void rejectsIndicesOutOfOrder() {
    KeyOccurrences occurrences = new KeyOccurrences();
    assertThrows(IllegalArgumentException.class, () -> occurrences.append(-1));
    occurrences.append(4);
    assertThrows(IllegalArgumentException.class, () -> occurrences.append(4));
    assertThrows(IllegalArgumentException.class, () -> occurrences.append(3));
    assertEquals(1, occurrences.size());
  }
}
