/**
 * Building and serving c2sp.org/tlog-vindex indexes.
 *
 * <p>{@link com.blomict.vindex.indexer.IndexBuilder} maps input log entries to keys and publishes
 * index states; each {@link com.blomict.vindex.indexer.IndexSnapshot} answers lookups against one
 * state, in the response formats the spec defines.
 */
@NullMarked
package com.blomict.vindex.indexer;

import org.jspecify.annotations.NullMarked;
