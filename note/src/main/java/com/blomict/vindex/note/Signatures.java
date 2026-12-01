package com.blomict.vindex.note;

import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.X509EncodedKeySpec;
import java.util.HexFormat;

/**
 * Raw Ed25519 and ML-DSA-44 operations on the JDK's own providers, with no third-party crypto.
 *
 * <p>A test checks these against every Wycheproof Ed25519 and ML-DSA-44 verification vector and
 * against the verdict of Go's {@code crypto/ed25519} and {@code crypto/mldsa} on each one. The JDK
 * and Go agree on all of them, including the Ed25519 edge cases Wycheproof marks "acceptable",
 * where implementations are allowed to differ.
 */
final class Signatures {

  /** DER SubjectPublicKeyInfo header for a raw 32-byte Ed25519 key (RFC 8410). */
  private static final byte[] ED25519_SPKI_PREFIX =
      HexFormat.of().parseHex("302a300506032b6570032100");

  /**
   * DER SubjectPublicKeyInfo header for a raw 1312-byte ML-DSA-44 key: algorithm OID
   * 2.16.840.1.101.3.4.3.17 with no parameters, then a 1313-byte BIT STRING.
   */
  private static final byte[] ML_DSA_44_SPKI_PREFIX =
      HexFormat.of().parseHex("30820532300b06096086480165030403110382052100");

  private Signatures() {}

  /** Decodes a raw public key of the right length for {@code type}. */
  static PublicKey decodePublicKey(SignatureType type, byte[] rawKey) {
    byte[] prefix = isEd25519(type) ? ED25519_SPKI_PREFIX : ML_DSA_44_SPKI_PREFIX;
    byte[] spki = new byte[prefix.length + rawKey.length];
    System.arraycopy(prefix, 0, spki, 0, prefix.length);
    System.arraycopy(rawKey, 0, spki, prefix.length, rawKey.length);
    try {
      return KeyFactory.getInstance(algorithm(type)).generatePublic(new X509EncodedKeySpec(spki));
    } catch (GeneralSecurityException e) {
      // The JDK accepts every key of the right length and only rejects bad points when
      // verifying, so this is not reachable with the lengths VerifierKey enforces.
      throw new IllegalArgumentException("public key cannot be decoded", e);
    }
  }

  /**
   * Verifies a pure Ed25519 or ML-DSA-44 signature, with the empty context string for ML-DSA-44.
   *
   * @return whether the signature is valid; malformed signatures are invalid, never an exception
   */
  static boolean verify(
      SignatureType type,
      PublicKey key,
      byte[] message,
      byte[] signature,
      int signatureOffset,
      int signatureLength) {
    try {
      Signature verifier = Signature.getInstance(algorithm(type));
      verifier.initVerify(key);
      verifier.update(message);
      return verifier.verify(signature, signatureOffset, signatureLength);
    } catch (SignatureException e) {
      // The JDK reports malformed signatures (wrong length, S >= L, points that do not decode,
      // bad ML-DSA hint encodings) by throwing rather than returning false.
      return false;
    } catch (GeneralSecurityException e) {
      // Both algorithms are mandatory in JDK 25 and the key was decoded by the same provider.
      throw new IllegalStateException("JDK cannot verify " + algorithm(type), e);
    }
  }

  private static boolean isEd25519(SignatureType type) {
    return type != SignatureType.COSIGNATURE_ML_DSA_44;
  }

  private static String algorithm(SignatureType type) {
    return isEd25519(type) ? "Ed25519" : "ML-DSA-44";
  }
}
