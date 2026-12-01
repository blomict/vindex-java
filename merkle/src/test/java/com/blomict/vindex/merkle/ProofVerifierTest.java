package com.blomict.vindex.merkle;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.blomict.vindex.merkle.Verification.Invalid;
import com.blomict.vindex.merkle.Verification.Reason;
import com.blomict.vindex.merkle.Verification.Valid;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.SplittableRandom;
import org.junit.jupiter.api.Test;

class ProofVerifierTest {

  private static final Verification VALID = new Valid();

  private static Verification invalid(Reason reason) {
    return new Invalid(reason);
  }

  // ---------------------------------------------------------------- inclusion

  @Test
  void everyInclusionProofVerifiesForTreesUpTo64() {
    for (int size = 1; size <= 64; size++) {
      MerkleTree tree = TestTrees.treeOfSize(size);
      for (int index = 0; index < size; index++) {
        assertEquals(
            VALID,
            ProofVerifier.verifyInclusion(
                TestTrees.leaf(index), index, size, tree.inclusionProof(index), tree.root()),
            size + "/" + index);
      }
    }
  }

  /** Flipping any single bit of any proof hash, the leaf or the root must break the proof. */
  @Test
  void everySingleBitFlipIsDetected() {
    MerkleTree tree = TestTrees.treeOfSize(13);
    int index = 6;
    Hash leaf = TestTrees.leaf(index);
    List<Hash> proof = tree.inclusionProof(index);
    for (int bit = 0; bit < 8 * Hash.SIZE; bit++) {
      for (int i = 0; i < proof.size(); i++) {
        List<Hash> tampered = new ArrayList<>(proof);
        tampered.set(i, TestTrees.flipBit(proof.get(i), bit));
        assertFalse(
            ProofVerifier.verifyInclusion(leaf, index, 13, tampered, tree.root()).isValid());
      }
      assertFalse(
          ProofVerifier.verifyInclusion(TestTrees.flipBit(leaf, bit), index, 13, proof, tree.root())
              .isValid());
      assertFalse(
          ProofVerifier.verifyInclusion(leaf, index, 13, proof, TestTrees.flipBit(tree.root(), bit))
              .isValid());
    }
  }

  @Test
  void proofForOneIndexDoesNotVerifyAnother() {
    MerkleTree tree = TestTrees.treeOfSize(20);
    List<Hash> proof = tree.inclusionProof(5);
    for (int other = 0; other < 20; other++) {
      if (other != 5) {
        assertFalse(
            ProofVerifier.verifyInclusion(TestTrees.leaf(5), other, 20, proof, tree.root())
                .isValid());
      }
    }
  }

  @Test
  void inclusionReportsPreciseReasons() {
    MerkleTree tree = TestTrees.treeOfSize(10);
    Hash leaf = TestTrees.leaf(3);
    List<Hash> proof = tree.inclusionProof(3);

    assertEquals(
        invalid(Reason.INDEX_OUT_OF_RANGE),
        ProofVerifier.verifyInclusion(leaf, 10, 10, proof, tree.root()));
    // Unsigned: -1L is 2^64 - 1, far larger than any tree size here.
    assertEquals(
        invalid(Reason.INDEX_OUT_OF_RANGE),
        ProofVerifier.verifyInclusion(leaf, -1L, 10, proof, tree.root()));

    List<Hash> longer = new ArrayList<>(proof);
    longer.add(TestTrees.leaf(99));
    assertEquals(
        invalid(Reason.PROOF_TOO_LONG),
        ProofVerifier.verifyInclusion(leaf, 3, 10, longer, tree.root()));

    assertEquals(
        invalid(Reason.PROOF_TOO_SHORT),
        ProofVerifier.verifyInclusion(
            leaf, 3, 10, proof.subList(0, proof.size() - 1), tree.root()));

    assertEquals(
        invalid(Reason.ROOT_MISMATCH),
        ProofVerifier.verifyInclusion(leaf, 3, 10, proof, TestTrees.leaf(0)));
  }

  @Test
  void oversizedInclusionProofIsRejectedBeforeHashing() {
    List<Hash> huge = Collections.nCopies(65, TestTrees.leaf(0));
    // A tree of 2^64 - 1 leaves still needs at most 64 hashes.
    assertEquals(
        invalid(Reason.PROOF_TOO_LONG),
        ProofVerifier.verifyInclusion(TestTrees.leaf(0), 0, -1L, huge, TestTrees.leaf(0)));
  }

  @Test
  void hugeUnsignedTreeSizeWithEmptyProofIsTooShort() {
    assertEquals(
        invalid(Reason.PROOF_TOO_SHORT),
        ProofVerifier.verifyInclusion(TestTrees.leaf(0), 0, -1L, List.of(), TestTrees.leaf(0)));
  }

  // -------------------------------------------------------------- consistency

  @Test
  void everyConsistencyProofVerifiesForTreesUpTo48() {
    for (int newSize = 1; newSize <= 48; newSize++) {
      MerkleTree tree = TestTrees.treeOfSize(newSize);
      for (int oldSize = 0; oldSize <= newSize; oldSize++) {
        assertEquals(
            VALID,
            ProofVerifier.verifyConsistency(
                oldSize,
                newSize,
                tree.consistencyProof(oldSize),
                tree.rootAt(oldSize),
                tree.root()),
            oldSize + "->" + newSize);
      }
    }
  }

  @Test
  void consistencyDetectsEveryTamperedProofHash() {
    MerkleTree tree = TestTrees.treeOfSize(27);
    for (int oldSize = 1; oldSize < 27; oldSize++) {
      List<Hash> proof = tree.consistencyProof(oldSize);
      for (int i = 0; i < proof.size(); i++) {
        List<Hash> tampered = new ArrayList<>(proof);
        tampered.set(i, TestTrees.flipBit(proof.get(i), i % 256));
        assertFalse(
            ProofVerifier.verifyConsistency(
                    oldSize, 27, tampered, tree.rootAt(oldSize), tree.root())
                .isValid(),
            oldSize + " element " + i);
      }
    }
  }

  @Test
  void rewrittenHistoryIsDetected() {
    // The new tree changes leaf 2 but keeps the same size: a log rewriting history.
    MerkleTree honest = TestTrees.treeOfSize(10);
    List<Hash> forged = new ArrayList<>();
    for (int i = 0; i < 20; i++) {
      forged.add(i == 2 ? TestTrees.leaf(1000) : TestTrees.leaf(i));
    }
    MerkleTree forgedTree = MerkleTree.of(forged);
    assertFalse(
        ProofVerifier.verifyConsistency(
                10, 20, forgedTree.consistencyProof(10), honest.root(), forgedTree.root())
            .isValid());
  }

  @Test
  void consistencyReportsPreciseReasons() {
    MerkleTree tree = TestTrees.treeOfSize(12);
    Hash oldRoot = tree.rootAt(5);
    List<Hash> proof = tree.consistencyProof(5);

    assertEquals(
        invalid(Reason.OLD_SIZE_EXCEEDS_NEW_SIZE),
        ProofVerifier.verifyConsistency(13, 12, List.of(), oldRoot, tree.root()));
    assertEquals(
        invalid(Reason.OLD_SIZE_EXCEEDS_NEW_SIZE),
        ProofVerifier.verifyConsistency(-1L, 12, List.of(), oldRoot, tree.root()));
    assertEquals(
        invalid(Reason.PROOF_NOT_EMPTY),
        ProofVerifier.verifyConsistency(12, 12, proof, tree.root(), tree.root()));
    assertEquals(
        invalid(Reason.PROOF_NOT_EMPTY),
        ProofVerifier.verifyConsistency(0, 12, proof, Rfc6962.EMPTY_ROOT, tree.root()));
    assertEquals(
        invalid(Reason.ROOT_MISMATCH),
        ProofVerifier.verifyConsistency(12, 12, List.of(), oldRoot, tree.root()));
    assertEquals(
        invalid(Reason.ROOT_MISMATCH),
        ProofVerifier.verifyConsistency(0, 12, List.of(), oldRoot, tree.root()));
    assertEquals(
        invalid(Reason.PROOF_TOO_SHORT),
        ProofVerifier.verifyConsistency(5, 12, List.of(), oldRoot, tree.root()));
    assertEquals(
        invalid(Reason.PROOF_TOO_SHORT),
        ProofVerifier.verifyConsistency(
            5, 12, proof.subList(0, proof.size() - 1), oldRoot, tree.root()));

    List<Hash> longer = new ArrayList<>(proof);
    longer.add(TestTrees.leaf(99));
    assertEquals(
        invalid(Reason.PROOF_TOO_LONG),
        ProofVerifier.verifyConsistency(5, 12, longer, oldRoot, tree.root()));
    assertEquals(
        invalid(Reason.PROOF_TOO_LONG),
        ProofVerifier.verifyConsistency(
            5, 12, Collections.nCopies(66, TestTrees.leaf(0)), oldRoot, tree.root()));
    assertEquals(
        invalid(Reason.ROOT_MISMATCH),
        ProofVerifier.verifyConsistency(5, 12, proof, TestTrees.leaf(0), tree.root()));
  }

  // ------------------------------------------------------------------ random

  @Test
  void randomTreesUpTo2000LeavesVerify() {
    var random = new SplittableRandom(0x6962);
    for (int round = 0; round < 40; round++) {
      int size = random.nextInt(1, 2001);
      MerkleTree tree = TestTrees.treeOfSize(size);
      int index = random.nextInt(size);
      assertTrue(
          ProofVerifier.verifyInclusion(
                  TestTrees.leaf(index), index, size, tree.inclusionProof(index), tree.root())
              .isValid(),
          "inclusion " + index + "/" + size);
      int oldSize = random.nextInt(size + 1);
      assertTrue(
          ProofVerifier.verifyConsistency(
                  oldSize, size, tree.consistencyProof(oldSize), tree.rootAt(oldSize), tree.root())
              .isValid(),
          "consistency " + oldSize + "->" + size);
    }
  }
}
