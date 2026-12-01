package com.blomict.vindex.tiles;

import java.io.FileNotFoundException;
import java.io.IOException;

/**
 * Reads tiles and entry bundles from a log, for example over HTTP or from a local mirror.
 *
 * <p>Implementations return the bytes exactly as served and do not need to check them: {@link
 * TiledTree} checks lengths, formats and hashes itself.
 */
@FunctionalInterface
public interface TileReader {

  /**
   * Reads a tile or entry bundle.
   *
   * @param tile the tile to read
   * @return its contents
   * @throws FileNotFoundException if the log does not serve it, such as a partial tile deleted
   *     after the full tile became available
   * @throws IOException if it cannot be read
   */
  byte[] read(TileId tile) throws IOException;
}
