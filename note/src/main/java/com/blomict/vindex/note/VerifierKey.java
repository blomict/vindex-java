package com.blomict.vindex.note;

import com.blomict.vindex.codec.MalformedEncodingException;
import com.blomict.vindex.codec.StrictBase64;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Objects;
import org.jspecify.annotations.Nullable;

/**
 * A trusted public key, with the key name and key ID that identify its signatures in a note.
 *
 * <p>The text form is a c2sp.org/signed-note verifier key ("vkey"): {@code <key name>+<key ID as 8
 * lowercase hex digits>+<base64 of type byte || public key>}. Instances are immutable and safe to
 * share between threads.
 */
public final class VerifierKey {

  private final String name;
  private final int keyId;
  private final SignatureType type;
  private final byte[] publicKey;
  private final PublicKey jcaKey;

  private VerifierKey(String name, int keyId, SignatureType type, byte[] publicKey) {
    this.name = name;
    this.keyId = keyId;
    this.type = type;
    this.publicKey = publicKey;
    this.jcaKey = Signatures.decodePublicKey(type, publicKey);
  }

  /**
   * Creates a verifier key, computing its key ID as {@code SHA-256(name || 0x0A || type ||
   * publicKey)[:4]}.
   *
   * @param name the key name, or cosigner name for cosignature types
   * @param type the signature type
   * @param publicKey the raw public key; copied
   * @return the verifier key
   * @throws IllegalArgumentException if the name is invalid or the key has the wrong length
   */
  public static VerifierKey of(String name, SignatureType type, byte[] publicKey) {
    checkName(name, type);
    if (publicKey.length != type.publicKeyLength()) {
      throw new IllegalArgumentException(
          type + " public key must be " + type.publicKeyLength() + " bytes");
    }
    byte[] key = publicKey.clone();
    return new VerifierKey(name, computeKeyId(name, type, key), type, key);
  }

  /**
   * Parses a verifier key.
   *
   * <p>The key ID must equal the one computed from the name and key, as in the Go reference
   * implementation, and the hex and base64 must be canonical.
   *
   * @param vkey the encoded verifier key
   * @return the verifier key
   * @throws IllegalArgumentException if {@code vkey} is malformed or of an unsupported type
   */
  public static VerifierKey parse(String vkey) {
    // The name cannot contain '+', so the first two '+' delimit it and the key ID. The base64
    // that follows may contain '+'.
    int nameEnd = vkey.indexOf('+');
    int idEnd = nameEnd < 0 ? -1 : vkey.indexOf('+', nameEnd + 1);
    if (idEnd < 0) {
      throw new IllegalArgumentException("verifier key must have three '+'-separated parts");
    }
    String name = vkey.substring(0, nameEnd);
    int keyId = parseKeyId(vkey.substring(nameEnd + 1, idEnd));
    byte[] encoded;
    try {
      encoded = StrictBase64.decode(vkey.substring(idEnd + 1));
    } catch (MalformedEncodingException e) {
      throw new IllegalArgumentException("verifier key has malformed base64", e);
    }
    if (encoded.length == 0) {
      throw new IllegalArgumentException("verifier key has no key material");
    }
    SignatureType type = SignatureType.fromId(encoded[0]);
    if (type == null) {
      throw new IllegalArgumentException("verifier key has an unsupported signature type");
    }
    VerifierKey key = of(name, type, Arrays.copyOfRange(encoded, 1, encoded.length));
    if (key.keyId != keyId) {
      throw new IllegalArgumentException("verifier key ID does not match its name and key");
    }
    return key;
  }

  /**
   * Returns the key name.
   *
   * @return the key name
   */
  public String name() {
    return name;
  }

  /**
   * Returns the 32-bit key ID.
   *
   * @return the key ID
   */
  public int keyId() {
    return keyId;
  }

  /**
   * Returns the signature type.
   *
   * @return the signature type
   */
  public SignatureType type() {
    return type;
  }

  /**
   * Returns a copy of the raw public key.
   *
   * @return a new array
   */
  public byte[] publicKey() {
    return publicKey.clone();
  }

  PublicKey jcaKey() {
    return jcaKey;
  }

  /** Returns the verifier key in its c2sp.org/signed-note text form. */
  @Override
  public String toString() {
    byte[] encoded = new byte[1 + publicKey.length];
    encoded[0] = type.id();
    System.arraycopy(publicKey, 0, encoded, 1, publicKey.length);
    return name + "+" + HexFormat.of().toHexDigits(keyId) + "+" + StrictBase64.encode(encoded);
  }

  @Override
  public boolean equals(@Nullable Object other) {
    return other instanceof VerifierKey that
        && name.equals(that.name)
        && type == that.type
        && Arrays.equals(publicKey, that.publicKey);
  }

  @Override
  public int hashCode() {
    return Objects.hash(name, type, Arrays.hashCode(publicKey));
  }

  private static void checkName(String name, SignatureType type) {
    if (type.isCosignature()) {
      if (!KeyNames.isValidCosignerName(name)) {
        throw new IllegalArgumentException(
            "cosigner name must be 1 to 255 bytes with no spaces, '+' or control characters");
      }
    } else if (!KeyNames.isValidKeyName(name)) {
      throw new IllegalArgumentException(
          "key name must be non-empty with no spaces, '+' or control characters");
    }
  }

  private static int parseKeyId(String hex) {
    // c2sp.org/signed-note specifies fixed-length lowercase hex.
    if (hex.length() != 8
        || !hex.chars().allMatch(c -> (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
      throw new IllegalArgumentException("verifier key ID must be 8 lowercase hex digits");
    }
    return HexFormat.fromHexDigits(hex);
  }

  private static int computeKeyId(String name, SignatureType type, byte[] publicKey) {
    MessageDigest sha256;
    try {
      sha256 = MessageDigest.getInstance("SHA-256");
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException("SHA-256 is mandatory in every JDK", e);
    }
    sha256.update(name.getBytes(StandardCharsets.UTF_8));
    sha256.update((byte) '\n');
    sha256.update(type.id());
    sha256.update(publicKey);
    byte[] digest = sha256.digest();
    return ((digest[0] & 0xff) << 24)
        | ((digest[1] & 0xff) << 16)
        | ((digest[2] & 0xff) << 8)
        | (digest[3] & 0xff);
  }
}
