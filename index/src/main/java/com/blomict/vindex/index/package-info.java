/**
 * Verifying c2sp.org/tlog-vindex lookups.
 *
 * <p>An index operator answers "which log entries mention this key?" and proves two things: that
 * its answer is the one committed to in a state published to a witnessed output log, and that the
 * answer is complete, with no matching key or entry left out. {@link
 * com.blomict.vindex.index.IndexVerifier} checks both before returning anything.
 */
@NullMarked
package com.blomict.vindex.index;

import org.jspecify.annotations.NullMarked;
