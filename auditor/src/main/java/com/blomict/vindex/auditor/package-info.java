/**
 * Auditing c2sp.org/tlog-vindex indexes.
 *
 * <p>A verifying client checks that an index answered according to the state it committed to. An
 * auditor checks that the committed states themselves are honest: {@link
 * com.blomict.vindex.auditor.IndexAuditor} reads every input log entry, derives its keys with its
 * own implementation of the mapping function, rebuilds every value log and the prefix tree, and
 * compares the result with each state in the output log. One mismatch proves that the operator
 * published a false state.
 */
@NullMarked
package com.blomict.vindex.auditor;

import org.jspecify.annotations.NullMarked;
