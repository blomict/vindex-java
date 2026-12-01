package com.blomict.vindex.note;

import org.jspecify.annotations.Nullable;

/**
 * The signature types this library verifies, with their identifier bytes from c2sp.org/signed-note.
 *
 * <p>c2sp.org/signed-note asks implementations to support only the types their design needs. These
 * are the three a transparency log client needs: the log's own Ed25519 signature and the two
 * checkpoint cosignature algorithms witnesses use.
 */
public enum SignatureType {

  /** Ed25519 over the note text (identifier {@code 0x01}), used by logs to sign checkpoints. */
  ED25519((byte) 0x01, 32, 64),

  /**
   * Timestamped Ed25519 checkpoint cosignature (identifier {@code 0x04}), from
   * c2sp.org/tlog-cosignature.
   */
  COSIGNATURE_ED25519((byte) 0x04, 32, Long.BYTES + 64),

  /**
   * Timestamped ML-DSA-44 checkpoint cosignature (identifier {@code 0x06}), from
   * c2sp.org/tlog-cosignature. This is the post-quantum algorithm the specs recommend.
   */
  COSIGNATURE_ML_DSA_44((byte) 0x06, 1312, Long.BYTES + 2420);

  private final byte id;
  private final int publicKeyLength;
  private final int signatureLength;

  SignatureType(byte id, int publicKeyLength, int signatureLength) {
    this.id = id;
    this.publicKeyLength = publicKeyLength;
    this.signatureLength = signatureLength;
  }

  /**
   * Returns the identifier byte used in key IDs and verifier keys.
   *
   * @return the identifier byte
   */
  public byte id() {
    return id;
  }

  /**
   * Returns the length of an encoded public key of this type.
   *
   * @return the length in bytes
   */
  public int publicKeyLength() {
    return publicKeyLength;
  }

  /** The signature length after the 4-byte key ID, including any 8-byte timestamp. */
  int signatureLength() {
    return signatureLength;
  }

  /** Whether signatures of this type carry a timestamp and are only valid on checkpoints. */
  boolean isCosignature() {
    return this != ED25519;
  }

  static @Nullable SignatureType fromId(byte id) {
    for (SignatureType type : values()) {
      if (type.id == id) {
        return type;
      }
    }
    return null;
  }
}
