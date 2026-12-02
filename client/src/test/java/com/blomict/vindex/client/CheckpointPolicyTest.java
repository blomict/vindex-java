package com.blomict.vindex.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.blomict.vindex.note.Checkpoint;
import com.blomict.vindex.note.NoteVerificationException;
import com.blomict.vindex.note.SignatureType;
import com.blomict.vindex.note.VerifierKey;
import org.junit.jupiter.api.Test;

class CheckpointPolicyTest {

  private static final byte[] CHECKPOINT = AndroidLog.file("checkpoint");

  @Test
  void acceptsTheLiveCheckpointWithBothWitnesses() {
    Checkpoint checkpoint = AndroidLog.policy(2).verify(CHECKPOINT);
    assertEquals(AndroidLog.ORIGIN, checkpoint.origin());
    assertEquals(AndroidLog.SIZE, checkpoint.size());
    assertEquals(AndroidLog.ROOT, checkpoint.rootHash().toString());
  }

  @Test
  void countsAWitnessWithTwoKeysOnce() {
    String ring = "staging.witness.transparency.goog/ring-any-bells";
    CheckpointPolicy.Builder builder =
        CheckpointPolicy.builder(AndroidLog.ORIGIN)
            .logKey(AndroidLog.logKey())
            .witness(AndroidLog.witnessKey(ring, 0))
            .witness(AndroidLog.witnessKey(ring, 1));
    assertEquals(AndroidLog.SIZE, builder.witnessQuorum(1).build().verify(CHECKPOINT).size());
    IllegalArgumentException e =
        assertThrows(IllegalArgumentException.class, () -> builder.witnessQuorum(2).build());
    assertEquals(
        "witness quorum must be from 0 to the number of distinct witnesses, 1", e.getMessage());
  }

  @Test
  void twoCosignaturesFromOneWitnessDoNotMakeAQuorumOfTwo() {
    // The only witness that cosigned uses two keys; the other trusted witness is absent.
    String ring = "staging.witness.transparency.goog/ring-any-bells";
    VerifierKey absent =
        VerifierKey.of(
            "example.com/absent-witness",
            SignatureType.COSIGNATURE_ED25519,
            new SyntheticLog().verifierKey.publicKey());
    CheckpointPolicy policy =
        CheckpointPolicy.builder(AndroidLog.ORIGIN)
            .logKey(AndroidLog.logKey())
            .witness(AndroidLog.witnessKey(ring, 0))
            .witness(AndroidLog.witnessKey(ring, 1))
            .witness(absent)
            .witnessQuorum(2)
            .build();
    CheckpointRejectedException e =
        assertThrows(CheckpointRejectedException.class, () -> policy.verify(CHECKPOINT));
    assertEquals("checkpoint has cosignatures from 1 of the 2 required witnesses", e.getMessage());
  }

  @Test
  void acceptsAPostQuantumWitnessAlone() {
    // Only ring-any-bells's ML-DSA-44 key: the checkpoint is accepted on the strength of the log
    // key and one post-quantum cosignature.
    VerifierKey mlDsa =
        AndroidLog.witnessKeys().stream()
            .filter(k -> k.type() == SignatureType.COSIGNATURE_ML_DSA_44)
            .findFirst()
            .orElseThrow();
    CheckpointPolicy policy =
        CheckpointPolicy.builder(AndroidLog.ORIGIN)
            .logKey(AndroidLog.logKey())
            .witness(mlDsa)
            .witnessQuorum(1)
            .build();
    assertEquals(AndroidLog.SIZE, policy.verify(CHECKPOINT).size());
  }

  @Test
  void rejectsCheckpointsWithoutEnoughWitnesses() {
    SyntheticLog other = new SyntheticLog();
    VerifierKey absent =
        VerifierKey.of(
            "example.com/absent-witness",
            SignatureType.COSIGNATURE_ED25519,
            other.verifierKey.publicKey());
    CheckpointPolicy policy =
        CheckpointPolicy.builder(AndroidLog.ORIGIN)
            .logKey(AndroidLog.logKey())
            .witness(AndroidLog.witnessKey("witness.navigli.sunlight.geomys.org", 0))
            .witness(absent)
            .witnessQuorum(2)
            .build();
    CheckpointRejectedException e =
        assertThrows(CheckpointRejectedException.class, () -> policy.verify(CHECKPOINT));
    assertEquals("checkpoint has cosignatures from 1 of the 2 required witnesses", e.getMessage());
  }

  @Test
  void rejectsCheckpointsNotSignedByTheLog() {
    // Signed by a trusted witness, but the configured log key signed nothing here.
    CheckpointPolicy policy =
        CheckpointPolicy.builder(AndroidLog.ORIGIN)
            .logKey(new SyntheticLog().verifierKey)
            .witness(AndroidLog.witnessKey("witness.navigli.sunlight.geomys.org", 0))
            .build();
    CheckpointRejectedException e =
        assertThrows(CheckpointRejectedException.class, () -> policy.verify(CHECKPOINT));
    assertEquals("checkpoint is not signed by the log", e.getMessage());
  }

  @Test
  void rejectsCheckpointsForAnotherLog() {
    CheckpointPolicy policy =
        CheckpointPolicy.builder("example.com/not-android").logKey(AndroidLog.logKey()).build();
    CheckpointRejectedException e =
        assertThrows(CheckpointRejectedException.class, () -> policy.verify(CHECKPOINT));
    assertEquals("checkpoint is for a different log", e.getMessage());
  }

  @Test
  void rejectsCheckpointsWithNoTrustedSignature() {
    CheckpointPolicy policy = new SyntheticLog().policy();
    assertThrows(NoteVerificationException.class, () -> policy.verify(CHECKPOINT));
  }

  @Test
  void validatesTheConfiguration() {
    VerifierKey log = AndroidLog.logKey();
    assertThrows(
        IllegalArgumentException.class, () -> CheckpointPolicy.builder(AndroidLog.ORIGIN).build());
    assertThrows(
        IllegalArgumentException.class,
        () -> CheckpointPolicy.builder(AndroidLog.ORIGIN).logKey(log).witness(log).build());
    assertThrows(
        IllegalArgumentException.class,
        () -> CheckpointPolicy.builder(AndroidLog.ORIGIN).logKey(log).witnessQuorum(-1).build());
    assertEquals(
        AndroidLog.ORIGIN,
        CheckpointPolicy.builder(AndroidLog.ORIGIN).logKey(log).build().origin());
  }
}
