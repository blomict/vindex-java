package com.blomict.vindex.index;

import com.blomict.vindex.note.Checkpoint;
import java.util.List;

/**
 * A verified key or prefix lookup: every key in the index that matched, and nothing else.
 *
 * @param target the key or prefix looked up
 * @param mode whether {@code target} was an exact key or a prefix
 * @param state the index state the lookup was answered from
 * @param outputCheckpoint the witnessed output log checkpoint that commits to {@code state}
 * @param matches the matching keys in increasing order; empty if the index proved there are none
 */
public record KeyLookup(
    String target,
    LookupMode mode,
    IndexState state,
    Checkpoint outputCheckpoint,
    List<KeyMatch> matches) {

  /** Copies {@code matches}. */
  public KeyLookup {
    matches = List.copyOf(matches);
  }
}
