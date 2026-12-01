package com.blomict.vindex.note;

/**
 * One unverified signature line of a signed note: {@code — <key name> base64(key ID || signature)}.
 *
 * <p>Nothing about a signature is trusted until a {@link NoteVerifier} has matched it to a trusted
 * key and checked it, so this class deliberately has no {@code toString}: the key name is untrusted
 * input and should not reach logs by accident.
 */
public final class NoteSignature {

  private final String keyName;
  private final int keyId;
  private final byte[] signature;

  NoteSignature(String keyName, int keyId, byte[] signature) {
    this.keyName = keyName;
    this.keyId = keyId;
    this.signature = signature;
  }

  /**
   * Returns the key name from the signature line.
   *
   * @return the untrusted key name
   */
  public String keyName() {
    return keyName;
  }

  /**
   * Returns the key ID, the first four bytes of the encoded signature.
   *
   * @return the key ID
   */
  public int keyId() {
    return keyId;
  }

  /**
   * Returns a copy of the signature bytes after the key ID, including any cosignature timestamp.
   *
   * @return a new array
   */
  public byte[] signature() {
    return signature.clone();
  }

  /** The signature bytes without a copy; callers in this package must not modify them. */
  byte[] signatureBytes() {
    return signature;
  }
}
