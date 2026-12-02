package com.blomict.vindex.auditor;

import java.util.Collection;

/**
 * A mapping function: the keys under which an index files an input log entry.
 *
 * <p>The index operator and its auditors must agree on the mapping function byte for byte. The spec
 * leaves its distribution open; auditors written in other languages are meant to implement it from
 * a prose definition rather than run the operator's code, so that a bug or backdoor in one
 * implementation shows up as a disagreement.
 */
@FunctionalInterface
public interface MapFunction {

  /**
   * Returns the keys of one input log entry.
   *
   * @param entry the entry bytes
   * @return the canonical keys, in any order; duplicates are discarded
   */
  Collection<String> keys(byte[] entry);
}
