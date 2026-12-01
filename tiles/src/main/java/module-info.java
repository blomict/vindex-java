/**
 * Tiled transparency logs (c2sp.org/tlog-tiles): tile paths, entry bundles, and inclusion and
 * consistency proofs built from tiles and checked against verified checkpoints.
 */
module com.blomict.vindex.tiles {
  requires static transitive org.jspecify;
  requires transitive com.blomict.vindex.note;
  requires com.blomict.vindex.codec;

  exports com.blomict.vindex.tiles;
}
