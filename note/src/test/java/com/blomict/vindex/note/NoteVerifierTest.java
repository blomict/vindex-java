package com.blomict.vindex.note;

import static com.blomict.vindex.note.TestNotes.utf8;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.fail;

import com.blomict.vindex.note.NoteVerificationException.Reason;
import com.blomict.vindex.note.TestNotes.GoCase;
import com.blomict.vindex.note.TestNotes.TestKey;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.OptionalLong;
import org.junit.jupiter.api.Test;

class NoteVerifierTest {

  private static final String CHECKPOINT =
      "example.com/log\n42\nCsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=\n";

  @Test
  void agreesWithGoOnEveryReferenceVector() {
    List<GoCase> cases = GoCase.load();
    assertEquals(9, cases.size());
    for (GoCase c : cases) {
      VerifiedNote verified = c.verifier().verify(SignedNote.parse(c.note()));
      List<String> actual = new ArrayList<>();
      for (VerifiedSignature s : verified.signatures()) {
        actual.add(
            s.key().name()
                + " "
                + HexFormat.of().toHexDigits(s.key().keyId())
                + " "
                + (s.timestamp().isPresent() ? Long.toString(s.timestamp().getAsLong()) : "-"));
      }
      assertEquals(c.verified(), actual, c.id());
      if (c.id().startsWith("checkpoint-")) {
        assertEquals(verified.text(), Checkpoint.from(verified).toString(), c.id());
      }
    }
  }

  @Test
  void readsTheCheckpointFromAVerifiedNote() {
    GoCase c = GoCase.named("checkpoint-all-signature-types");
    Checkpoint checkpoint = Checkpoint.from(c.verifier().verify(SignedNote.parse(c.note())));
    assertEquals("example.com/behind-the-sofa", checkpoint.origin());
    assertEquals(20852163L, checkpoint.size());
    assertEquals("CsUYapGGPo4dkMgIAUqom/Xajj7h2fB2MPA3j2jxq2I=", checkpoint.rootHash().toString());
  }

  @Test
  void aVerifiedNoteThatIsNotACheckpointHasNoCheckpoint() {
    GoCase c = GoCase.named("text-with-empty-lines");
    VerifiedNote verified = c.verifier().verify(SignedNote.parse(c.note()));
    assertThrows(MalformedNoteException.class, () -> Checkpoint.from(verified));
  }

  @Test
  void everyBitFlipInATrustedSignatureRejectsTheWholeNote() {
    GoCase c = GoCase.named("checkpoint-all-signature-types");
    NoteVerifier verifier = c.verifier();
    SignedNote original = SignedNote.parse(c.note());
    int checked = 0;
    for (int i = 0; i < original.signatures().size(); i++) {
      byte[] signature = original.signatures().get(i).signature();
      boolean mlDsa = signature.length > 100;
      for (int bit = 0; bit < signature.length * 8; bit++) {
        // Every bit of the Ed25519 signatures and of every timestamp; one bit of every byte of
        // the 2420-byte ML-DSA-44 signature, rotating through the bit positions.
        if (mlDsa && bit >= 64 && bit % 8 != (bit / 8) % 8) {
          continue;
        }
        byte[] mutated = signature.clone();
        mutated[bit / 8] ^= (byte) (1 << (bit % 8));
        List<NoteSignature> signatures = new ArrayList<>(original.signatures());
        signatures.set(i, TestNotes.withSignature(signatures.get(i), mutated));
        SignedNote note = SignedNote.parse(TestNotes.encode(original.text(), signatures));
        assertRejected(verifier, note, Reason.INVALID_SIGNATURE);
        checked++;
      }
    }
    assertEquals(64 * 8 + 72 * 8 + 64 + 2420, checked);
  }

  @Test
  void everyBitFlipInTheTextIsRejected() {
    GoCase c = GoCase.named("checkpoint-all-signature-types");
    NoteVerifier verifier = c.verifier();
    byte[] note = c.note();
    int textLength = SignedNote.parse(note).textBytes().length;
    for (int bit = 0; bit < textLength * 8; bit++) {
      byte[] mutated = note.clone();
      mutated[bit / 8] ^= (byte) (1 << (bit % 8));
      SignedNote parsed;
      try {
        parsed = SignedNote.parse(mutated);
      } catch (MalformedNoteException e) {
        continue; // also a rejection
      }
      assertRejected(verifier, parsed, Reason.INVALID_SIGNATURE);
    }
  }

  @Test
  void aSignatureWhoseKeyIdNoLongerMatchesIsIgnored() {
    GoCase c = GoCase.named("checkpoint-all-signature-types");
    NoteVerifier verifier = c.verifier();
    SignedNote original = SignedNote.parse(c.note());
    for (int bit = 0; bit < 32; bit++) {
      List<NoteSignature> signatures = new ArrayList<>(original.signatures());
      NoteSignature log = signatures.get(0);
      signatures.set(
          0, new NoteSignature(log.keyName(), log.keyId() ^ (1 << bit), log.signature()));
      VerifiedNote verified =
          verifier.verify(SignedNote.parse(TestNotes.encode(original.text(), signatures)));
      assertEquals(
          List.of("example.com/witness-ed25519", "example.com/witness-ml-dsa-44"),
          verified.signatures().stream().map(s -> s.key().name()).toList());
    }
  }

  @Test
  void aSignatureWhoseNameNoLongerMatchesIsIgnored() {
    GoCase c = GoCase.named("text-with-empty-lines");
    SignedNote original = SignedNote.parse(c.note());
    NoteSignature log = original.signatures().get(0);
    NoteSignature renamed = new NoteSignature("example.com/other", log.keyId(), log.signature());
    SignedNote note = SignedNote.parse(TestNotes.encode(original.text(), List.of(renamed)));
    assertRejected(c.verifier(), note, Reason.NO_TRUSTED_SIGNATURE);
  }

  @Test
  void rejectsNotesWithoutTrustedSignatures() {
    GoCase c = GoCase.named("checkpoint-all-signature-types");
    NoteVerifier stranger =
        NoteVerifier.of(
            List.of(TestKey.generate("example.com/stranger", SignatureType.ED25519).verifierKey()));
    NoteVerificationException e =
        assertThrows(
            NoteVerificationException.class, () -> stranger.verify(SignedNote.parse(c.note())));
    assertEquals(Reason.NO_TRUSTED_SIGNATURE, e.reason());
    assertEquals("note has no signature from a trusted key", e.getMessage());
  }

  @Test
  void verifiesJavaSignedNotesOfEveryType() {
    TestKey log = TestKey.generate("example.com/log", SignatureType.ED25519);
    TestKey ed = TestKey.generate("example.com/w1", SignatureType.COSIGNATURE_ED25519);
    TestKey pq = TestKey.generate("example.com/w2", SignatureType.COSIGNATURE_ML_DSA_44);
    String note =
        CHECKPOINT
            + "\n"
            + log.signatureLineFor(CHECKPOINT, 0)
            + ed.signatureLineFor(CHECKPOINT, 1_700_000_000L)
            + pq.signatureLineFor(CHECKPOINT, Long.MAX_VALUE);
    VerifiedNote verified =
        NoteVerifier.of(List.of(log.verifierKey(), ed.verifierKey(), pq.verifierKey()))
            .verify(SignedNote.parse(utf8(note)));
    assertEquals(
        List.of(
            new VerifiedSignature(log.verifierKey(), OptionalLong.empty()),
            new VerifiedSignature(ed.verifierKey(), OptionalLong.of(1_700_000_000L)),
            new VerifiedSignature(pq.verifierKey(), OptionalLong.of(Long.MAX_VALUE))),
        verified.signatures());
    assertEquals(CHECKPOINT, verified.text());
    assertEquals(3, verified.signedNote().signatures().size());
    assertThrows(UnsupportedOperationException.class, () -> verified.signatures().clear());
  }

  @Test
  void rejectsCosignaturesOnNotesThatAreNotCheckpoints() {
    String text = "not\na checkpoint\n";
    TestKey ed = TestKey.generate("example.com/w", SignatureType.COSIGNATURE_ED25519);
    byte[] signature = ed.cosign(1, NoteVerifier.ed25519CosignatureMessage(1, utf8(text)));
    String note =
        text + "\n" + TestNotes.signatureLine("example.com/w", ed.verifierKey().keyId(), signature);
    assertRejected(
        NoteVerifier.of(List.of(ed.verifierKey())),
        SignedNote.parse(utf8(note)),
        Reason.INVALID_SIGNATURE,
        "not a valid checkpoint");
  }

  @Test
  void rejectsMlDsa44CosignaturesOnCheckpointsWithExtensionLines() {
    // The signature is cryptographically valid over the CosignedSubtree message, which does not
    // cover extension lines. Accepting it would let anyone attach arbitrary extension lines.
    String text = CHECKPOINT + "extension\n";
    TestKey pq = TestKey.generate("example.com/w", SignatureType.COSIGNATURE_ML_DSA_44);
    byte[] signature =
        pq.cosign(7, NoteVerifier.cosignedSubtree("example.com/w", 7, Checkpoint.parse(text)));
    String note =
        text + "\n" + TestNotes.signatureLine("example.com/w", pq.verifierKey().keyId(), signature);
    assertRejected(
        NoteVerifier.of(List.of(pq.verifierKey())),
        SignedNote.parse(utf8(note)),
        Reason.INVALID_SIGNATURE,
        "cannot cover checkpoint extension lines");
  }

  @Test
  void rejectsCosignatureTimestampsAboveTwoToTheSixtyThreeMinusOne() {
    TestKey ed = TestKey.generate("example.com/w", SignatureType.COSIGNATURE_ED25519);
    long timestamp = Long.MIN_VALUE; // 2^63 as an unsigned value
    byte[] message =
        utf8("cosignature/v1\ntime " + Long.toUnsignedString(timestamp) + "\n" + CHECKPOINT);
    String note =
        CHECKPOINT
            + "\n"
            + TestNotes.signatureLine(
                "example.com/w", ed.verifierKey().keyId(), ed.cosign(timestamp, message));
    assertRejected(
        NoteVerifier.of(List.of(ed.verifierKey())),
        SignedNote.parse(utf8(note)),
        Reason.INVALID_SIGNATURE,
        "timestamp above 2^63 - 1");
  }

  @Test
  void rejectsTrustedSignaturesOfTheWrongLength() {
    for (SignatureType type : SignatureType.values()) {
      TestKey key = TestKey.generate("example.com/k", type);
      for (int length : new int[] {1, type.signatureLength() - 1, type.signatureLength() + 1}) {
        String note =
            CHECKPOINT
                + "\n"
                + TestNotes.signatureLine(
                    "example.com/k", key.verifierKey().keyId(), new byte[length]);
        assertRejected(
            NoteVerifier.of(List.of(key.verifierKey())),
            SignedNote.parse(utf8(note)),
            Reason.INVALID_SIGNATURE,
            "wrong length");
      }
    }
  }

  @Test
  void oneInvalidTrustedSignatureRejectsANoteWithOtherValidOnes() {
    TestKey log = TestKey.generate("example.com/log", SignatureType.ED25519);
    TestKey witness = TestKey.generate("example.com/w", SignatureType.COSIGNATURE_ED25519);
    TestKey other = TestKey.generate("example.com/w", SignatureType.COSIGNATURE_ED25519);
    // A well-formed cosignature by a different key, labelled with the trusted witness's name and
    // key ID: it matches the trusted key, so it must verify, and it does not.
    byte[] signature = other.cosign(5, NoteVerifier.ed25519CosignatureMessage(5, utf8(CHECKPOINT)));
    String forged =
        TestNotes.signatureLine("example.com/w", witness.verifierKey().keyId(), signature);
    String note = CHECKPOINT + "\n" + log.signatureLineFor(CHECKPOINT, 0) + forged;
    assertRejected(
        NoteVerifier.of(List.of(log.verifierKey(), witness.verifierKey())),
        SignedNote.parse(utf8(note)),
        Reason.INVALID_SIGNATURE,
        "signature by trusted key example.com/w does not verify");
  }

  @Test
  void rejectsEmptyAndAmbiguousConfigurations() {
    assertThrows(IllegalArgumentException.class, () -> NoteVerifier.of(List.of()));
    VerifierKey key = TestKey.generate("example.com/k", SignatureType.ED25519).verifierKey();
    IllegalArgumentException e =
        assertThrows(IllegalArgumentException.class, () -> NoteVerifier.of(List.of(key, key)));
    assertEquals("two trusted keys share a key name and key ID", e.getMessage());
  }

  @Test
  void theVerifiedNoteKeepsTheParsedNote() {
    GoCase c = GoCase.named("checkpoint-unknown-signers");
    SignedNote note = SignedNote.parse(c.note());
    VerifiedNote verified = c.verifier().verify(note);
    assertSame(note, verified.signedNote());
    assertEquals(3, note.signatures().size());
    assertEquals(1, verified.signatures().size());
  }

  private static void assertRejected(NoteVerifier verifier, SignedNote note, Reason reason) {
    try {
      verifier.verify(note);
      fail("note was accepted");
    } catch (NoteVerificationException e) {
      assertEquals(reason, e.reason(), e.getMessage());
    }
  }

  private static void assertRejected(
      NoteVerifier verifier, SignedNote note, Reason reason, String expectedMessage) {
    NoteVerificationException e =
        assertThrows(NoteVerificationException.class, () -> verifier.verify(note));
    assertEquals(reason, e.reason());
    TestNotes.assertMessageContains(e, expectedMessage);
  }
}
