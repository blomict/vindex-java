package com.blomict.vindex.note;

import com.blomict.vindex.codec.MalformedEncodingException;
import com.blomict.vindex.codec.StrictBase64;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;

/**
 * A parsed but unverified c2sp.org/signed-note: a text ending in a newline, a blank line, and one
 * or more signature lines.
 *
 * <p>Parsing is strict. The note must be valid UTF-8 with no control characters other than newline,
 * every signature must be canonical base64, and no two signatures may share both key name and key
 * ID (c2sp.org/tlog-checkpoint forbids this; the Go implementation instead silently drops the
 * repeats). The text of a note must be ignored until it is verified: pass the note to a {@link
 * NoteVerifier}.
 */
public final class SignedNote {

  /** The largest accepted note: 1 MiB, room for 100 ML-DSA-44 cosignatures with long names. */
  public static final int MAX_SIZE = 1 << 20;

  /**
   * The most signatures accepted in one note. c2sp.org/signed-note requires at least 16; 100
   * matches the Go reference implementation.
   */
  public static final int MAX_SIGNATURES = 100;

  private static final String SIGNATURE_PREFIX = "— ";

  private final String text;
  private final byte[] textBytes;
  private final List<NoteSignature> signatures;

  private SignedNote(String text, List<NoteSignature> signatures) {
    this.text = text;
    // Strict decoding is lossless, so this re-encoding is exactly the signed bytes.
    this.textBytes = text.getBytes(StandardCharsets.UTF_8);
    this.signatures = List.copyOf(signatures);
  }

  /**
   * Parses a signed note.
   *
   * @param encoded the untrusted note bytes
   * @return the parsed note
   * @throws MalformedNoteException if the note is not in the exact signed-note format
   */
  public static SignedNote parse(byte[] encoded) {
    if (encoded.length > MAX_SIZE) {
      throw new MalformedNoteException("note is larger than " + MAX_SIZE + " bytes");
    }
    String note = decodeUtf8(encoded);
    for (int i = 0; i < note.length(); i++) {
      char c = note.charAt(i);
      if (c < 0x20 && c != '\n') {
        throw new MalformedNoteException("note contains a control character at index " + i);
      }
    }
    // The text may contain empty lines; the last one separates it from the signatures.
    int separator = note.lastIndexOf("\n\n");
    if (separator < 0) {
      throw new MalformedNoteException("note has no empty line before its signatures");
    }
    String text = note.substring(0, separator + 1);
    String block = note.substring(separator + 2);
    if (block.isEmpty()) {
      throw new MalformedNoteException("note has no signatures");
    }
    if (!block.endsWith("\n")) {
      throw new MalformedNoteException("note does not end with a newline");
    }
    List<NoteSignature> signatures = new ArrayList<>();
    Set<KeyRef> seen = new HashSet<>();
    for (int start = 0; start < block.length(); ) {
      int end = block.indexOf('\n', start);
      if (signatures.size() == MAX_SIGNATURES) {
        throw new MalformedNoteException("note has more than " + MAX_SIGNATURES + " signatures");
      }
      NoteSignature signature = parseSignatureLine(block.substring(start, end));
      if (!seen.add(new KeyRef(signature.keyName(), signature.keyId()))) {
        throw new MalformedNoteException(
            "note has two signatures with the same key name and key ID");
      }
      signatures.add(signature);
      start = end + 1;
    }
    return new SignedNote(text, signatures);
  }

  /**
   * Returns the note text, including its final newline. Untrusted until verified.
   *
   * @return the text
   */
  public String text() {
    return text;
  }

  /**
   * Returns the signatures, in the order they appear in the note.
   *
   * @return an unmodifiable list
   */
  public List<NoteSignature> signatures() {
    return signatures;
  }

  /** The signed bytes without a copy; callers in this package must not modify them. */
  byte[] textBytes() {
    return textBytes;
  }

  private static String decodeUtf8(byte[] encoded) {
    // new String(bytes, UTF_8) would silently replace malformed input with U+FFFD.
    CharsetDecoder decoder =
        StandardCharsets.UTF_8
            .newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT);
    try {
      return decoder.decode(ByteBuffer.wrap(encoded)).toString();
    } catch (CharacterCodingException e) {
      throw new MalformedNoteException("note is not valid UTF-8");
    }
  }

  private static NoteSignature parseSignatureLine(String line) {
    if (!line.startsWith(SIGNATURE_PREFIX)) {
      throw new MalformedNoteException("signature line does not start with an em dash and a space");
    }
    int space = line.indexOf(' ', SIGNATURE_PREFIX.length());
    if (space < 0) {
      throw new MalformedNoteException("signature line has no signature after the key name");
    }
    String name = line.substring(SIGNATURE_PREFIX.length(), space);
    if (!KeyNames.isValidKeyName(name)) {
      throw new MalformedNoteException("signature line has an invalid key name");
    }
    byte[] decoded;
    try {
      decoded = StrictBase64.decode(line.substring(space + 1));
    } catch (MalformedEncodingException e) {
      throw new MalformedNoteException("signature is not canonical base64", e);
    }
    // Four bytes of key ID and at least one byte of signature.
    if (decoded.length < 5) {
      throw new MalformedNoteException("signature is shorter than 5 bytes");
    }
    int keyId =
        ((decoded[0] & 0xff) << 24)
            | ((decoded[1] & 0xff) << 16)
            | ((decoded[2] & 0xff) << 8)
            | (decoded[3] & 0xff);
    byte[] signature = new byte[decoded.length - 4];
    System.arraycopy(decoded, 4, signature, 0, signature.length);
    return new NoteSignature(name, keyId, signature);
  }

  /** A key name and key ID pair, which identifies a key. */
  record KeyRef(String name, int keyId) {}
}
