package com.blomict.vindex.note;

import com.blomict.vindex.note.NoteVerificationException.Reason;
import com.blomict.vindex.note.SignedNote.KeyRef;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collection;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.OptionalLong;

/**
 * Verifies signed notes against a fixed set of trusted keys, following c2sp.org/signed-note:
 *
 * <ul>
 *   <li>A signature is matched to a trusted key by key name and key ID together. Signatures from
 *       unknown keys are ignored, even if their name or their ID (but not both) matches a trusted
 *       key.
 *   <li>Every signature from a trusted key must verify, or the whole note is rejected.
 *   <li>At least one signature from a trusted key must verify.
 * </ul>
 *
 * <p>Cosignatures (types {@code 0x04} and {@code 0x06}) are only valid on notes whose text is a
 * checkpoint, and their timestamps must be at most 2<sup>63</sup>&nbsp;&minus;&nbsp;1, as in the Go
 * reference implementation. ML-DSA-44 cosignatures do not cover extension lines, so they are
 * rejected on checkpoints that have any.
 *
 * <p>Instances are immutable and safe to share between threads.
 */
public final class NoteVerifier {

  private static final byte[] SUBTREE_LABEL = "subtree/v1\n\0".getBytes(StandardCharsets.US_ASCII);

  private final Map<KeyRef, VerifierKey> trustedKeys;

  private NoteVerifier(Map<KeyRef, VerifierKey> trustedKeys) {
    this.trustedKeys = Map.copyOf(trustedKeys);
  }

  /**
   * Creates a verifier that trusts the given keys.
   *
   * @param trustedKeys the trusted keys
   * @return the verifier
   * @throws IllegalArgumentException if there are no keys, or two share a key name and key ID
   */
  public static NoteVerifier of(Collection<VerifierKey> trustedKeys) {
    if (trustedKeys.isEmpty()) {
      throw new IllegalArgumentException("at least one trusted key is required");
    }
    Map<KeyRef, VerifierKey> byRef = new HashMap<>();
    for (VerifierKey key : trustedKeys) {
      if (byRef.putIfAbsent(new KeyRef(key.name(), key.keyId()), key) != null) {
        throw new IllegalArgumentException("two trusted keys share a key name and key ID");
      }
    }
    return new NoteVerifier(byRef);
  }

  /**
   * Verifies a note.
   *
   * @param note the parsed note
   * @return the verified note, with the signatures that verified
   * @throws NoteVerificationException if a trusted key's signature is invalid, or there is none
   */
  public VerifiedNote verify(SignedNote note) {
    List<VerifiedSignature> verified = new ArrayList<>();
    for (NoteSignature signature : note.signatures()) {
      VerifierKey key = trustedKeys.get(new KeyRef(signature.keyName(), signature.keyId()));
      if (key != null) {
        verified.add(verify(note, signature, key));
      }
    }
    if (verified.isEmpty()) {
      throw new NoteVerificationException(
          Reason.NO_TRUSTED_SIGNATURE, "note has no signature from a trusted key");
    }
    return new VerifiedNote(note, verified);
  }

  private static VerifiedSignature verify(
      SignedNote note, NoteSignature signature, VerifierKey key) {
    byte[] bytes = signature.signatureBytes();
    SignatureType type = key.type();
    if (bytes.length != type.signatureLength()) {
      throw invalid(key, "has the wrong length");
    }
    if (!type.isCosignature()) {
      if (!Signatures.verify(type, key.jcaKey(), note.textBytes(), bytes, 0, bytes.length)) {
        throw invalid(key, "does not verify");
      }
      return new VerifiedSignature(key, OptionalLong.empty());
    }
    long timestamp = ByteBuffer.wrap(bytes).getLong();
    if (timestamp < 0) {
      throw invalid(key, "has a timestamp above 2^63 - 1");
    }
    Checkpoint checkpoint;
    try {
      checkpoint = Checkpoint.parse(note.text());
    } catch (MalformedNoteException e) {
      throw invalid(key, "is a cosignature, but the note is not a valid checkpoint");
    }
    byte[] message;
    if (type == SignatureType.COSIGNATURE_ED25519) {
      message = ed25519CosignatureMessage(timestamp, note.textBytes());
    } else {
      if (!checkpoint.extensionLines().isEmpty()) {
        throw invalid(key, "is ML-DSA-44, which cannot cover checkpoint extension lines");
      }
      message = cosignedSubtree(key.name(), timestamp, checkpoint);
    }
    if (!Signatures.verify(
        type, key.jcaKey(), message, bytes, Long.BYTES, bytes.length - Long.BYTES)) {
      throw invalid(key, "does not verify");
    }
    return new VerifiedSignature(key, OptionalLong.of(timestamp));
  }

  /**
   * The Ed25519 cosignature message from c2sp.org/tlog-cosignature: {@code "cosignature/v1\ntime
   * <timestamp>\n"} followed by the checkpoint text, extension lines included.
   */
  static byte[] ed25519CosignatureMessage(long timestamp, byte[] checkpointText) {
    byte[] header =
        ("cosignature/v1\ntime " + timestamp + "\n").getBytes(StandardCharsets.US_ASCII);
    byte[] message = new byte[header.length + checkpointText.length];
    System.arraycopy(header, 0, message, 0, header.length);
    System.arraycopy(checkpointText, 0, message, header.length, checkpointText.length);
    return message;
  }

  /**
   * The ML-DSA-44 cosignature message from c2sp.org/tlog-cosignature: the {@code CosignedSubtree}
   * structure for the subtree [0, size) of the checkpoint.
   *
   * <pre>
   * struct {
   *     uint8 label[12] = "subtree/v1\n\0";
   *     opaque cosigner_name&lt;1..2^8-1&gt;;
   *     uint64 timestamp;
   *     opaque log_origin&lt;1..2^8-1&gt;;
   *     uint64 start;
   *     uint64 end;
   *     uint8 hash[32];
   * } CosignedSubtree;
   * </pre>
   *
   * <p>Both names fit the one-byte length prefixes: {@link VerifierKey} and {@link Checkpoint}
   * limit them to 255 bytes.
   */
  static byte[] cosignedSubtree(String cosignerName, long timestamp, Checkpoint checkpoint) {
    byte[] name = cosignerName.getBytes(StandardCharsets.UTF_8);
    byte[] origin = checkpoint.origin().getBytes(StandardCharsets.UTF_8);
    ByteBuffer message =
        ByteBuffer.allocate(
            SUBTREE_LABEL.length + 1 + name.length + 8 + 1 + origin.length + 8 + 8 + 32);
    message.put(SUBTREE_LABEL);
    message.put((byte) name.length).put(name);
    message.putLong(timestamp);
    message.put((byte) origin.length).put(origin);
    message.putLong(0);
    message.putLong(checkpoint.size());
    message.put(checkpoint.rootHash().toBytes());
    return message.array();
  }

  private static NoteVerificationException invalid(VerifierKey key, String problem) {
    // The key name comes from trusted configuration, so it is safe to include.
    return new NoteVerificationException(
        Reason.INVALID_SIGNATURE, "signature by trusted key " + key.name() + " " + problem);
  }
}
