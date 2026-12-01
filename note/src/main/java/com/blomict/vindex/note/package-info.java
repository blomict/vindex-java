/**
 * Signed notes, verifier keys and checkpoints.
 *
 * <p>Untrusted bytes enter through {@link com.blomict.vindex.note.SignedNote#parse(byte[])}, which
 * enforces the exact wire format. The only way to obtain a {@link
 * com.blomict.vindex.note.VerifiedNote} is from {@link
 * com.blomict.vindex.note.NoteVerifier#verify(SignedNote)}, and the only way to obtain a {@link
 * com.blomict.vindex.note.Checkpoint} is from a verified note. So code that holds a checkpoint
 * knows it was signed by a trusted key, as c2sp.org/signed-note requires.
 */
@NullMarked
package com.blomict.vindex.note;

import org.jspecify.annotations.NullMarked;
