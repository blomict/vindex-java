package com.blomict.vindex.auditor;

import com.blomict.vindex.index.IndexState;

/**
 * An index state that an audit accepted: the auditor reproduced its prefix tree root from the input
 * log.
 *
 * @param index the state's output log entry index
 * @param state the state
 * @param keyCount the number of distinct keys in the state's prefix tree
 */
public record AuditedState(long index, IndexState state, int keyCount) {}
