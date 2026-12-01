package com.blomict.vindex.note;

import java.util.List;

/**
 * A signed note with at least one valid signature from a trusted key, and no invalid ones.
 *
 * <p>Only {@link NoteVerifier#verify(SignedNote)} creates instances, so holding one is proof that
 * verification succeeded.
 */
public final class VerifiedNote {

  private final SignedNote note;
  private final List<VerifiedSignature> signatures;

  VerifiedNote(SignedNote note, List<VerifiedSignature> signatures) {
    this.note = note;
    this.signatures = List.copyOf(signatures);
  }

  /**
   * Returns the verified note text, including its final newline.
   *
   * @return the text
   */
  public String text() {
    return note.text();
  }

  /**
   * Returns the signatures that verified, in note order. Signatures from keys that are not trusted
   * are not included.
   *
   * @return an unmodifiable, non-empty list
   */
  public List<VerifiedSignature> signatures() {
    return signatures;
  }

  /**
   * Returns the note as parsed, including signatures from keys that are not trusted.
   *
   * @return the signed note
   */
  public SignedNote signedNote() {
    return note;
  }
}
