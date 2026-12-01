package com.blomict.vindex.note;

import com.blomict.vindex.codec.MalformedEncodingException;
import com.blomict.vindex.codec.StrictBase64;
import com.blomict.vindex.codec.StrictDecimal;
import com.blomict.vindex.merkle.Hash;
import com.blomict.vindex.merkle.Rfc6962;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * A transparency log checkpoint (c2sp.org/tlog-checkpoint): the log's origin, tree size and RFC
 * 6962 root hash, plus optional extension lines.
 *
 * <p>A checkpoint can only be obtained {@linkplain #from(VerifiedNote) from a verified note},
 * because c2sp.org/signed-note requires the text of an unverified note to be ignored.
 */
public final class Checkpoint {

  private final String origin;
  private final long size;
  private final Hash rootHash;
  private final List<String> extensionLines;

  private Checkpoint(String origin, long size, Hash rootHash, List<String> extensionLines) {
    this.origin = origin;
    this.size = size;
    this.rootHash = rootHash;
    this.extensionLines = List.copyOf(extensionLines);
  }

  /**
   * Reads the checkpoint in a verified note.
   *
   * @param note a note verified by a {@link NoteVerifier}
   * @return the checkpoint
   * @throws MalformedNoteException if the note text is not a checkpoint
   */
  public static Checkpoint from(VerifiedNote note) {
    return parse(note.text());
  }

  /**
   * Parses checkpoint text. The text comes from a parsed note, so it is valid UTF-8 with no control
   * characters other than newline.
   */
  static Checkpoint parse(String text) {
    if (!text.endsWith("\n")) {
      throw new MalformedNoteException("checkpoint does not end with a newline");
    }
    List<String> lines = new ArrayList<>();
    for (int start = 0; start < text.length(); ) {
      int end = text.indexOf('\n', start);
      if (end == start) {
        throw new MalformedNoteException("checkpoint has an empty line");
      }
      lines.add(text.substring(start, end));
      start = end + 1;
    }
    if (lines.size() < 3) {
      throw new MalformedNoteException("checkpoint has fewer than three lines");
    }
    String origin = lines.get(0);
    if (!KeyNames.isValidCosignerName(origin)) {
      throw new MalformedNoteException(
          "checkpoint origin must be 1 to 255 bytes with no spaces or '+'");
    }
    long size;
    try {
      size = StrictDecimal.parseUnsigned(lines.get(1));
    } catch (MalformedEncodingException e) {
      throw new MalformedNoteException("checkpoint tree size is not a canonical decimal", e);
    }
    // The Go implementations parse tree sizes as int64. Rejecting larger sizes keeps verdicts
    // identical, and no real log will reach 2^63 entries.
    if (size < 0) {
      throw new MalformedNoteException("checkpoint tree size exceeds 2^63 - 1");
    }
    Hash rootHash;
    try {
      rootHash = Hash.of(StrictBase64.decodeFixed(lines.get(2), Hash.SIZE));
    } catch (MalformedEncodingException e) {
      throw new MalformedNoteException(
          "checkpoint root hash is not 32 bytes of canonical base64", e);
    }
    // An empty tree has exactly one root hash, so any other value is provably false.
    if (size == 0 && !rootHash.equals(Rfc6962.EMPTY_ROOT)) {
      throw new MalformedNoteException("checkpoint for an empty tree has the wrong root hash");
    }
    return new Checkpoint(origin, size, rootHash, lines.subList(3, lines.size()));
  }

  /**
   * Returns the log origin, which identifies the log.
   *
   * @return the origin
   */
  public String origin() {
    return origin;
  }

  /**
   * Returns the tree size: the number of entries in the log.
   *
   * @return the tree size, from 0 to 2<sup>63</sup>&nbsp;&minus;&nbsp;1
   */
  public long size() {
    return size;
  }

  /**
   * Returns the RFC 6962 root hash of the tree at this size.
   *
   * @return the root hash
   */
  public Hash rootHash() {
    return rootHash;
  }

  /**
   * Returns the extension lines, which are opaque and not covered by ML-DSA-44 cosignatures.
   *
   * @return an unmodifiable list, usually empty
   */
  public List<String> extensionLines() {
    return extensionLines;
  }

  @Override
  public boolean equals(@Nullable Object other) {
    return other instanceof Checkpoint that
        && size == that.size
        && origin.equals(that.origin)
        && rootHash.equals(that.rootHash)
        && extensionLines.equals(that.extensionLines);
  }

  @Override
  public int hashCode() {
    return Objects.hash(origin, size, rootHash, extensionLines);
  }

  /** Returns the checkpoint text, exactly as it was signed. */
  @Override
  public String toString() {
    StringBuilder text = new StringBuilder();
    text.append(origin).append('\n').append(size).append('\n').append(rootHash).append('\n');
    extensionLines.forEach(line -> text.append(line).append('\n'));
    return text.toString();
  }
}
