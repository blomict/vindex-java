/**
 * Fetching and verifying a live tiled transparency log over HTTP.
 *
 * <p>Nothing the server sends is trusted until it has been checked: checkpoints against a {@link
 * com.blomict.vindex.client.CheckpointPolicy}, and tiles against the checkpoint by {@link
 * com.blomict.vindex.tiles.TiledTree}.
 */
@NullMarked
package com.blomict.vindex.client;

import org.jspecify.annotations.NullMarked;
