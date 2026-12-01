package com.blomict.vindex.note;

import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.Signature;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Objects;

/** Shared test helpers: resource loading, Java-side signing and note encoding. */
final class TestNotes {

  private TestNotes() {}

  static List<String> resourceLines(String name) {
    try (InputStream in = Objects.requireNonNull(TestNotes.class.getResourceAsStream(name), name)) {
      String content = new String(in.readAllBytes(), StandardCharsets.UTF_8);
      return content.lines().toList();
    } catch (IOException e) {
      throw new UncheckedIOException(e);
    }
  }

  /** Asserts that a throwable's message contains the expected text. */
  static void assertMessageContains(Throwable e, String expected) {
    String message = String.valueOf(e.getMessage());
    assertTrue(message.contains(expected), () -> "unexpected message: " + message);
  }

  static byte[] utf8(String s) {
    return s.getBytes(StandardCharsets.UTF_8);
  }

  /** Encodes a signature line for a key ID and signature bytes. */
  static String signatureLine(String name, int keyId, byte[] signature) {
    byte[] encoded = ByteBuffer.allocate(4 + signature.length).putInt(keyId).put(signature).array();
    return "— " + name + " " + Base64.getEncoder().encodeToString(encoded) + "\n";
  }

  /** Re-encodes a parsed note, so tests can mutate its parts. */
  static byte[] encode(String text, List<NoteSignature> signatures) {
    StringBuilder note = new StringBuilder(text).append('\n');
    for (NoteSignature s : signatures) {
      note.append(signatureLine(s.keyName(), s.keyId(), s.signature()));
    }
    return utf8(note.toString());
  }

  static NoteSignature withSignature(NoteSignature s, byte[] signature) {
    return new NoteSignature(s.keyName(), s.keyId(), signature);
  }

  /** A freshly generated key pair with its verifier key. */
  record TestKey(KeyPair pair, VerifierKey verifierKey) {

    static TestKey generate(String name, SignatureType type) {
      try {
        KeyPairGenerator generator =
            KeyPairGenerator.getInstance(
                type == SignatureType.COSIGNATURE_ML_DSA_44 ? "ML-DSA-44" : "Ed25519");
        KeyPair pair = generator.generateKeyPair();
        byte[] spki = pair.getPublic().getEncoded();
        byte[] raw = Arrays.copyOfRange(spki, spki.length - type.publicKeyLength(), spki.length);
        return new TestKey(pair, VerifierKey.of(name, type, raw));
      } catch (GeneralSecurityException e) {
        throw new IllegalStateException(e);
      }
    }

    byte[] sign(byte[] message) {
      try {
        Signature signer =
            Signature.getInstance(
                verifierKey.type() == SignatureType.COSIGNATURE_ML_DSA_44
                    ? "ML-DSA-44"
                    : "Ed25519");
        signer.initSign(pair.getPrivate());
        signer.update(message);
        return signer.sign();
      } catch (GeneralSecurityException e) {
        throw new IllegalStateException(e);
      }
    }

    /** Signs a cosignature with an arbitrary 64-bit timestamp over the given message. */
    byte[] cosign(long timestamp, byte[] message) {
      byte[] signature = sign(message);
      return ByteBuffer.allocate(8 + signature.length).putLong(timestamp).put(signature).array();
    }

    /** A complete, correctly formed signature line by this key over a note text. */
    String signatureLineFor(String text, long timestamp) {
      byte[] signature =
          switch (verifierKey.type()) {
            case ED25519 -> sign(utf8(text));
            case COSIGNATURE_ED25519 ->
                cosign(timestamp, NoteVerifier.ed25519CosignatureMessage(timestamp, utf8(text)));
            case COSIGNATURE_ML_DSA_44 ->
                cosign(
                    timestamp,
                    NoteVerifier.cosignedSubtree(
                        verifierKey.name(), timestamp, Checkpoint.parse(text)));
          };
      return signatureLine(verifierKey.name(), verifierKey.keyId(), signature);
    }
  }

  /** A case from go-note-vectors.txt. */
  record GoCase(String id, List<String> trusted, String noteBase64, List<String> verified) {

    static List<GoCase> load() {
      List<GoCase> cases = new ArrayList<>();
      String id = null;
      List<String> trusted = new ArrayList<>();
      String note = null;
      List<String> verified = new ArrayList<>();
      for (String line : resourceLines("go-note-vectors.txt")) {
        if (line.isEmpty() || line.startsWith("#")) {
          continue;
        }
        int space = line.indexOf(' ');
        String keyword = space < 0 ? line : line.substring(0, space);
        String value = space < 0 ? "" : line.substring(space + 1);
        switch (keyword) {
          case "case" -> {
            id = value;
            trusted = new ArrayList<>();
            note = null;
            verified = new ArrayList<>();
          }
          case "trust" -> trusted.add(value);
          case "note" -> note = value;
          case "verified" -> verified.add(value);
          case "end" ->
              cases.add(
                  new GoCase(
                      Objects.requireNonNull(id),
                      List.copyOf(trusted),
                      Objects.requireNonNull(note),
                      List.copyOf(verified)));
          default -> throw new IllegalStateException("unexpected line: " + line);
        }
      }
      return cases;
    }

    static GoCase named(String id) {
      return load().stream().filter(c -> c.id.equals(id)).findFirst().orElseThrow();
    }

    byte[] note() {
      return Base64.getDecoder().decode(noteBase64);
    }

    NoteVerifier verifier() {
      return NoteVerifier.of(trusted.stream().map(VerifierKey::parse).toList());
    }
  }
}
