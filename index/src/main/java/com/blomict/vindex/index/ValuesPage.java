package com.blomict.vindex.index;

import com.blomict.vindex.merkle.Hash;
import java.util.List;
import org.jspecify.annotations.Nullable;

/**
 * A verified page of a key's value log: input log entry indices at which the key appears, newest
 * page first.
 *
 * @param preceding how many older entries precede this page
 * @param entryIndices the entry indices on this page, in increasing order
 * @param olderRoot the value log root of the older entries, against which the next page verifies;
 *     null when {@code preceding} is 0
 */
public record ValuesPage(long preceding, List<Long> entryIndices, @Nullable Hash olderRoot) {

  /** Copies {@code entryIndices}. */
  public ValuesPage {
    entryIndices = List.copyOf(entryIndices);
  }

  /**
   * Whether older entries remain to be fetched.
   *
   * @return whether {@code preceding} is positive
   */
  public boolean hasOlder() {
    return preceding > 0;
  }

  /**
   * The {@code before} cursor for the next, older page: this page's first entry index.
   *
   * @return the cursor
   */
  public long nextBefore() {
    return entryIndices.get(0);
  }
}
