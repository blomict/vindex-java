/**
 * Tiled transparency logs.
 *
 * <p>Tiles and entry bundles come from an untrusted server. Nothing read from them is returned
 * until it has been checked against a {@link com.blomict.vindex.note.Checkpoint}, which itself can
 * only come from a verified signed note.
 */
@NullMarked
package com.blomict.vindex.tiles;

import org.jspecify.annotations.NullMarked;
